using System.Threading.Tasks;
using Microsoft.Extensions.Options;
using Rnwood.Smtp4dev.Server.Settings;

namespace Rnwood.Smtp4dev.Server
{
    /// <summary>
    /// Selects the configured spam scoring backend and applies the result to a message.
    /// </summary>
    public class MessageSpamScorer
    {
        private readonly IOptionsMonitor<ServerOptions> optionsMonitor;
        private readonly SpamAssassinService spamAssassinService;
        private readonly RspamdService rspamdService;
        private readonly RspamdProcessManager rspamdProcessManager;

        public MessageSpamScorer(IOptionsMonitor<ServerOptions> optionsMonitor, SpamAssassinService spamAssassinService, RspamdService rspamdService, RspamdProcessManager rspamdProcessManager = null)
        {
            this.optionsMonitor = optionsMonitor;
            this.spamAssassinService = spamAssassinService;
            this.rspamdService = rspamdService;
            this.rspamdProcessManager = rspamdProcessManager;
        }

        public async Task ScoreMessageAsync(DbModel.Message message)
        {
            var options = optionsMonitor.CurrentValue;
            var useRspamd = options.RspamdEnabled || (options.RspamdAutoStart && rspamdProcessManager?.IsRunning == true);
            if (useRspamd)
            {
                await rspamdService.ScoreMessageAsync(message);
            }
            else
            {
                await spamAssassinService.ScoreMessageAsync(message);
            }
        }

        public void ScoreMessage(DbModel.Message message)
        {
            ScoreMessageAsync(message).GetAwaiter().GetResult();
        }
    }
}
