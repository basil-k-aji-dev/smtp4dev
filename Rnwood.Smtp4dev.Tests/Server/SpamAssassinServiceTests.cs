using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Rnwood.Smtp4dev.Server;
using Rnwood.Smtp4dev.Server.Settings;
using Rnwood.Smtp4dev.Tests.TestHelpers;
using Xunit;

namespace Rnwood.Smtp4dev.Tests.Server
{
    public class SpamAssassinServiceTests
    {
        private const string SpamResponse =
            "SPAMD/1.1 0 EX_OK\r\n" +
            "Content-length: 46\r\n" +
            "Spam: True ; 12.3 / 5.0\r\n" +
            "\r\n" +
            "AWL,HTML_IMAGE_ONLY_08,SUBJ_OBFUSCATED\r\n";

        private const string HamResponse =
            "SPAMD/1.1 0 EX_OK\r\n" +
            "Content-length: 0\r\n" +
            "Spam: False ; 0.4 / 5.0\r\n" +
            "\r\n";

        [Fact]
        public void ParseResponse_Spam_ReturnsScoreThresholdAndRules()
        {
            var result = SpamAssassinService.ParseResponse(Encoding.UTF8.GetBytes(SpamResponse));

            result.IsSpam.Should().BeTrue();
            result.Score.Should().Be(12.3);
            result.Threshold.Should().Be(5.0);
            result.Rules.Should().Equal("AWL", "HTML_IMAGE_ONLY_08", "SUBJ_OBFUSCATED");
        }

        [Fact]
        public void ParseResponse_Ham_ReturnsEmptyRules()
        {
            var result = SpamAssassinService.ParseResponse(Encoding.UTF8.GetBytes(HamResponse));

            result.IsSpam.Should().BeFalse();
            result.Score.Should().Be(0.4);
            result.Threshold.Should().Be(5.0);
            result.Rules.Should().BeEmpty();
        }

        [Fact]
        public void ParseResponse_NonZeroSpamdStatus_Throws()
        {
            var response = "SPAMD/1.1 76 EX_PROTOCOL error\r\n\r\n";

            Action act = () => SpamAssassinService.ParseResponse(Encoding.UTF8.GetBytes(response));

            act.Should().Throw<InvalidOperationException>();
        }

        [Fact]
        public void ParseResponse_NegativeScore_Parses()
        {
            var response = "SPAMD/1.1 0 EX_OK\r\nSpam: False ; -1.5 / 5.0\r\n\r\nBAYES_00\r\n";

            var result = SpamAssassinService.ParseResponse(Encoding.UTF8.GetBytes(response));

            result.Score.Should().Be(-1.5);
            result.IsSpam.Should().BeFalse();
            result.Rules.Should().Equal("BAYES_00");
        }

        [Fact]
        public async Task CheckAsync_SendsSymbolsRequestAndParsesResponse()
        {
            var messageData = Encoding.ASCII.GetBytes("Subject: Test\r\n\r\nHello spam\r\n");
            string receivedRequest = null;

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;

            var serverTask = Task.Run(async () =>
            {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var requestStream = new MemoryStream();
                await stream.CopyToAsync(requestStream);
                receivedRequest = Encoding.UTF8.GetString(requestStream.ToArray());

                var responseBytes = Encoding.UTF8.GetBytes(SpamResponse);
                await stream.WriteAsync(responseBytes, 0, responseBytes.Length);
                await stream.FlushAsync();
            });

            try
            {
                var result = await SpamAssassinService.CheckAsync(messageData, "127.0.0.1", port, 5);

                result.IsSpam.Should().BeTrue();
                result.Score.Should().Be(12.3);
                result.Threshold.Should().Be(5.0);
                result.Rules.Should().Contain("SUBJ_OBFUSCATED");

                var serverCompleted = await Task.WhenAny(serverTask, Task.Delay(TimeSpan.FromSeconds(5)));
                serverCompleted.Should().Be(serverTask);

                receivedRequest.Should().StartWith("SYMBOLS SPAMC/1.5\r\n");
                receivedRequest.Should().Contain($"Content-length: {messageData.Length}\r\n");
                receivedRequest.Should().EndWith("Subject: Test\r\n\r\nHello spam\r\n");
            }
            finally
            {
                listener.Stop();
            }
        }

        [Fact]
        public async Task ScoreMessageAsync_Disabled_LeavesMessageUnscored()
        {
            var options = new TestOptionsMonitor<ServerOptions>(new ServerOptions { SpamAssassinEnabled = false });
            var service = new SpamAssassinService(options, NullLogger<SpamAssassinService>.Instance);
            var message = new DbModel.Message { Id = Guid.NewGuid(), Data = Encoding.ASCII.GetBytes("Subject: Test\r\n\r\nHello\r\n") };

            await service.ScoreMessageAsync(message);

            message.SpamScore.Should().BeNull();
            message.SpamThreshold.Should().BeNull();
            message.SpamIsSpam.Should().BeNull();
            message.SpamRules.Should().BeNull();
        }

        [Fact]
        public async Task ScoreMessageAsync_UnavailableServer_LeavesMessageUnscoredWithoutThrowing()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var unusedPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();

            var options = new TestOptionsMonitor<ServerOptions>(new ServerOptions
            {
                SpamAssassinEnabled = true,
                SpamAssassinHost = "127.0.0.1",
                SpamAssassinPort = unusedPort,
                SpamAssassinTimeoutSeconds = 1
            });
            var service = new SpamAssassinService(options, NullLogger<SpamAssassinService>.Instance);
            var message = new DbModel.Message { Id = Guid.NewGuid(), Data = Encoding.ASCII.GetBytes("Subject: Test\r\n\r\nHello\r\n") };

            await service.ScoreMessageAsync(message);

            message.SpamScore.Should().BeNull();
            message.SpamRules.Should().BeNull();
        }

        [Fact]
        public async Task ScoreMessageAsync_AppliesResultToMessage()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;

            var serverTask = Task.Run(async () =>
            {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                var buffer = new byte[8192];
                while (await stream.ReadAsync(buffer, 0, buffer.Length) > 0)
                {
                }

                var responseBytes = Encoding.UTF8.GetBytes(SpamResponse);
                await stream.WriteAsync(responseBytes, 0, responseBytes.Length);
                await stream.FlushAsync();
            });

            try
            {
                var options = new TestOptionsMonitor<ServerOptions>(new ServerOptions
                {
                    SpamAssassinEnabled = true,
                    SpamAssassinHost = "127.0.0.1",
                    SpamAssassinPort = port,
                    SpamAssassinTimeoutSeconds = 5
                });
                var service = new SpamAssassinService(options, NullLogger<SpamAssassinService>.Instance);
                var message = new DbModel.Message { Id = Guid.NewGuid(), Data = Encoding.ASCII.GetBytes("Subject: Test\r\n\r\nHello\r\n") };

                await service.ScoreMessageAsync(message);

                message.SpamScore.Should().Be(12.3);
                message.SpamThreshold.Should().Be(5.0);
                message.SpamIsSpam.Should().BeTrue();
                message.SpamRules.Should().Be("[\"AWL\",\"HTML_IMAGE_ONLY_08\",\"SUBJ_OBFUSCATED\"]");

                var serverCompleted = await Task.WhenAny(serverTask, Task.Delay(TimeSpan.FromSeconds(5)));
                serverCompleted.Should().Be(serverTask);
            }
            finally
            {
                listener.Stop();
            }
        }
    }
}
