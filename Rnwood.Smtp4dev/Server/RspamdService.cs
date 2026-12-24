using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Rnwood.Smtp4dev.Server.Settings;

namespace Rnwood.Smtp4dev.Server
{
    public class RspamdScanResult
    {
        public double Score { get; set; }
        public double Threshold { get; set; }
        public string Action { get; set; } = "";
        public bool IsSpam { get; set; }
        public string[] Rules { get; set; } = Array.Empty<string>();
    }

    /// <summary>
    /// Scores messages with an external Rspamd instance using its HTTP API
    /// (POST /checkv2 on the normal worker, usually port 11333).
    /// </summary>
    public class RspamdService
    {
        public const int DefaultPort = 11333;

        private readonly IOptionsMonitor<ServerOptions> optionsMonitor;
        private readonly ILogger<RspamdService> logger;

        public RspamdService(IOptionsMonitor<ServerOptions> optionsMonitor, ILogger<RspamdService> logger)
        {
            this.optionsMonitor = optionsMonitor;
            this.logger = logger;
        }

        /// <summary>
        /// Scores and populates the spam fields on the given message. Never throws: if Rspamd is
        /// disabled or unavailable the message is simply left unscored.
        /// </summary>
        public async Task ScoreMessageAsync(DbModel.Message message, CancellationToken cancellationToken = default)
        {
            var options = optionsMonitor.CurrentValue;
            if (message?.Data == null || message.Data.Length == 0)
            {
                return;
            }

            try
            {
                var result = await CheckAsync(message.Data, options.RspamdHost, options.RspamdPort, options.RspamdTimeoutSeconds, cancellationToken);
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
                logger.LogWarning("Rspamd check timed out after {timeout} seconds. MessageId: {messageId}", options.RspamdTimeoutSeconds, message.Id);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Rspamd check failed. Host: {host}, Port: {port}, MessageId: {messageId}", options.RspamdHost, options.RspamdPort, message.Id);
            }
        }

        public void ScoreMessage(DbModel.Message message)
        {
            ScoreMessageAsync(message).GetAwaiter().GetResult();
        }

        internal static async Task<RspamdScanResult> CheckAsync(byte[] messageData, string host, int port, int timeoutSeconds = 15, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(host))
            {
                host = "127.0.0.1";
            }
            if (port <= 0 || port > 65535)
            {
                throw new ArgumentOutOfRangeException(nameof(port), "Rspamd port must be between 1 and 65535.");
            }
            if (timeoutSeconds <= 0)
            {
                timeoutSeconds = 15;
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://{host}:{port}/checkv2");
            request.Content = new ByteArrayContent(messageData);
            request.Headers.TryAddWithoutValidation("From", "");
            request.Headers.TryAddWithoutValidation("Rcpt", "");
            request.Headers.TryAddWithoutValidation("Ip", "127.0.0.1");

            using var client = new HttpClient();
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseContentRead, timeoutCts.Token).ConfigureAwait(false);
            var responseText = await response.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new InvalidOperationException($"Rspamd returned HTTP {(int)response.StatusCode}: {responseText}");
            }

            return ParseResponse(responseText);
        }

        internal static RspamdScanResult ParseResponse(string json)
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;

            var score = GetDouble(root, "score");
            var threshold = GetDouble(root, "required_score");
            var action = root.TryGetProperty("action", out var actionElement) && actionElement.ValueKind == JsonValueKind.String
                ? actionElement.GetString() ?? ""
                : "";
            var isSkipped = root.TryGetProperty("is_skipped", out var skippedElement) && skippedElement.ValueKind == JsonValueKind.True;

            var rules = new List<string>();
            if (root.TryGetProperty("symbols", out var symbols) && symbols.ValueKind == JsonValueKind.Object)
            {
                foreach (var symbol in symbols.EnumerateObject())
                {
                    var symbolScore = 0.0;
                    if (symbol.Value.ValueKind == JsonValueKind.Object && symbol.Value.TryGetProperty("score", out var scoreElement))
                    {
                        if (scoreElement.ValueKind == JsonValueKind.Number)
                        {
                            scoreElement.TryGetDouble(out symbolScore);
                        }
                        else if (scoreElement.ValueKind == JsonValueKind.String && double.TryParse(scoreElement.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed))
                        {
                            symbolScore = parsed;
                        }
                    }

                    if (Math.Abs(symbolScore) > 0.0001)
                    {
                        rules.Add(symbol.Name);
                    }
                }
            }

            var isSpam = !isSkipped && !string.Equals(action, "no action", StringComparison.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(action))
            {
                isSpam = score >= threshold && threshold > 0;
            }

            return new RspamdScanResult
            {
                Score = score,
                Threshold = threshold,
                Action = action,
                IsSpam = isSpam,
                Rules = rules.ToArray()
            };
        }

        private static double GetDouble(JsonElement element, string propertyName)
        {
            if (!element.TryGetProperty(propertyName, out var value))
            {
                return 0;
            }
            if (value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out var number))
            {
                return number;
            }
            if (value.ValueKind == JsonValueKind.String && double.TryParse(value.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed))
            {
                return parsed;
            }
            return 0;
        }
    }
}
