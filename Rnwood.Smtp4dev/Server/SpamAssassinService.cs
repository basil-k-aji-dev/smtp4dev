using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Rnwood.Smtp4dev.Server.Settings;

namespace Rnwood.Smtp4dev.Server
{
    public class SpamAssassinResult
    {
        public double Score { get; set; }
        public double Threshold { get; set; }
        public bool IsSpam { get; set; }
        public string[] Rules { get; set; } = Array.Empty<string>();
    }

    /// <summary>
    /// Scores messages with an external SpamAssassin spamd server using the spamd/spamc
    /// TCP protocol (the same protocol used by spamc). No external binaries are required.
    /// </summary>
    public class SpamAssassinService
    {
        private const string ProtocolVersion = "SPAMC/1.5";

        private readonly IOptionsMonitor<ServerOptions> optionsMonitor;
        private readonly ILogger<SpamAssassinService> logger;

        public SpamAssassinService(IOptionsMonitor<ServerOptions> optionsMonitor, ILogger<SpamAssassinService> logger)
        {
            this.optionsMonitor = optionsMonitor;
            this.logger = logger;
        }

        /// <summary>
        /// Scores and populates the spam fields on the given message. Never throws: if SpamAssassin
        /// is disabled or unavailable the message is simply left unscored.
        /// </summary>
        public async Task ScoreMessageAsync(DbModel.Message message, CancellationToken cancellationToken = default)
        {
            var options = optionsMonitor.CurrentValue;
            if (!options.SpamAssassinEnabled || message?.Data == null || message.Data.Length == 0)
            {
                return;
            }

            try
            {
                var result = await CheckAsync(message.Data, options.SpamAssassinHost, options.SpamAssassinPort, options.SpamAssassinTimeoutSeconds, cancellationToken);
                if (result != null)
                {
                    message.SpamScore = result.Score;
                    message.SpamThreshold = result.Threshold;
                    message.SpamIsSpam = result.IsSpam;
                    message.SpamRules = JsonSerializer.Serialize(result.Rules);
                }
            }
            catch (OperationCanceledException)
            {
                logger.LogWarning("SpamAssassin check timed out after {timeout} seconds. MessageId: {messageId}", options.SpamAssassinTimeoutSeconds, message.Id);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "SpamAssassin check failed. Host: {host}, Port: {port}, MessageId: {messageId}", options.SpamAssassinHost, options.SpamAssassinPort, message.Id);
            }
        }

        public void ScoreMessage(DbModel.Message message)
        {
            ScoreMessageAsync(message).GetAwaiter().GetResult();
        }

        public Task<SpamAssassinResult> CheckAsync(byte[] messageData, CancellationToken cancellationToken = default)
        {
            var options = optionsMonitor.CurrentValue;
            return CheckAsync(messageData, options.SpamAssassinHost, options.SpamAssassinPort, options.SpamAssassinTimeoutSeconds, cancellationToken);
        }

        internal static async Task<SpamAssassinResult> CheckAsync(byte[] messageData, string host, int port, int timeoutSeconds, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(host))
            {
                host = "localhost";
            }
            if (port <= 0 || port > 65535)
            {
                throw new ArgumentOutOfRangeException(nameof(port), "SpamAssassin port must be between 1 and 65535.");
            }
            if (timeoutSeconds <= 0)
            {
                timeoutSeconds = 10;
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
            var token = timeoutCts.Token;

            using var client = new TcpClient();
            await client.ConnectAsync(host, port, token).ConfigureAwait(false);

            using var stream = client.GetStream();

            var header = $"SYMBOLS {ProtocolVersion}\r\nUser: smtp4dev\r\nContent-length: {messageData.Length}\r\n\r\n";
            using var headerWithBody = new MemoryStream(header.Length + messageData.Length);
            var headerBytes = Encoding.ASCII.GetBytes(header);
            headerWithBody.Write(headerBytes, 0, headerBytes.Length);
            headerWithBody.Write(messageData, 0, messageData.Length);
            headerWithBody.Position = 0;

            await headerWithBody.CopyToAsync(stream, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);
            client.Client.Shutdown(SocketShutdown.Send);

            using var responseStream = new MemoryStream();
            await stream.CopyToAsync(responseStream, token).ConfigureAwait(false);

            return ParseResponse(responseStream.ToArray());
        }

        internal static SpamAssassinResult ParseResponse(byte[] responseBytes)
        {
            var responseText = Encoding.UTF8.GetString(responseBytes);
            var headerEnd = responseText.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var separatorLength = 4;
            if (headerEnd < 0)
            {
                headerEnd = responseText.IndexOf("\n\n", StringComparison.Ordinal);
                separatorLength = 2;
            }
            if (headerEnd < 0)
            {
                throw new InvalidOperationException("SpamAssassin returned an incomplete response (no header separator).");
            }

            var headerText = responseText.Substring(0, headerEnd);
            var bodyText = responseText.Substring(headerEnd + separatorLength);
            var lines = headerText.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);

            var statusMatch = Regex.Match(lines[0], @"^SPAMD/\S+\s+(\d+)");
            if (!statusMatch.Success)
            {
                throw new InvalidOperationException($"SpamAssassin returned an invalid response: '{lines[0]}'.");
            }
            if (statusMatch.Groups[1].Value != "0")
            {
                throw new InvalidOperationException($"SpamAssassin returned error status: '{lines[0]}'.");
            }

            var spamLine = lines.FirstOrDefault(l => l.StartsWith("Spam:", StringComparison.OrdinalIgnoreCase));
            if (spamLine == null)
            {
                throw new InvalidOperationException("SpamAssassin response did not contain a Spam: header.");
            }

            var value = spamLine.Substring("Spam:".Length).Trim();
            var semicolon = value.IndexOf(';');
            var isSpamText = (semicolon >= 0 ? value.Substring(0, semicolon) : value).Trim();
            var scoreText = semicolon >= 0 ? value.Substring(semicolon + 1) : "";
            var scoreMatch = Regex.Match(scoreText, @"^\s*([-+]?[0-9]*\.?[0-9]+)\s*/\s*([-+]?[0-9]*\.?[0-9]+)");
            if (!scoreMatch.Success)
            {
                throw new InvalidOperationException($"SpamAssassin returned an unparsable Spam: header '{spamLine}'.");
            }

            var score = double.Parse(scoreMatch.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture);
            var threshold = double.Parse(scoreMatch.Groups[2].Value, NumberStyles.Float, CultureInfo.InvariantCulture);
            var isSpam = isSpamText.Equals("true", StringComparison.OrdinalIgnoreCase)
                || isSpamText.Equals("yes", StringComparison.OrdinalIgnoreCase);

            var rules = bodyText
                .Split(new[] { ',', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(r => r.Trim())
                .Where(r => r.Length > 0)
                .ToArray();

            return new SpamAssassinResult
            {
                Score = score,
                Threshold = threshold,
                IsSpam = isSpam,
                Rules = rules
            };
        }
    }
}
