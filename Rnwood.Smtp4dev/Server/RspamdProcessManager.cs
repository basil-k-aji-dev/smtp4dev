using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Rnwood.Smtp4dev.Server.Settings;

namespace Rnwood.Smtp4dev.Server
{
    /// <summary>
    /// Starts and stops a bundled Rspamd runtime (if present next to smtp4dev) so that
    /// spam scoring works out of the box without a separate installation.
    /// </summary>
    public class RspamdProcessManager : IHostedService, IDisposable
    {
        private readonly IOptionsMonitor<ServerOptions> optionsMonitor;
        private readonly ILogger<RspamdProcessManager> logger;
        private Process process;

        public RspamdProcessManager(IOptionsMonitor<ServerOptions> optionsMonitor, ILogger<RspamdProcessManager> logger)
        {
            this.optionsMonitor = optionsMonitor;
            this.logger = logger;
        }

        public bool IsRunning { get; private set; }

        public string BundledRuntimeDirectory { get; private set; }

        public async Task StartAsync(CancellationToken cancellationToken)
        {
            try
            {
                var options = optionsMonitor.CurrentValue;
                if (!options.RspamdAutoStart)
                {
                    return;
                }

                if (!IsLoopbackHost(options.RspamdHost))
                {
                    return;
                }

                var runtimeDir = FindBundledRuntime();
                if (runtimeDir == null)
                {
                    return;
                }
                BundledRuntimeDirectory = runtimeDir;

                var pingHost = NormalizeHost(options.RspamdHost);
                if (await IsServerUpAsync(pingHost, options.RspamdPort, cancellationToken))
                {
                    logger.LogInformation("Rspamd is already running on {host}:{port}; using the existing instance", pingHost, options.RspamdPort);
                    IsRunning = true;
                    return;
                }

                StartBundledProcess(runtimeDir, options);

                var timeout = TimeSpan.FromSeconds(Math.Clamp(options.RspamdTimeoutSeconds, 5, 30));
                var deadline = DateTime.UtcNow + timeout;
                while (DateTime.UtcNow < deadline && !cancellationToken.IsCancellationRequested)
                {
                    if (process != null && process.HasExited)
                    {
                        logger.LogWarning("Bundled Rspamd process exited during startup with code {exitCode}", process.ExitCode);
                        IsRunning = false;
                        return;
                    }

                    if (await IsServerUpAsync(pingHost, options.RspamdPort, cancellationToken))
                    {
                        IsRunning = true;
                        logger.LogInformation("Bundled Rspamd runtime started from {runtimeDir} and is listening on {host}:{port}", runtimeDir, pingHost, options.RspamdPort);
                        return;
                    }

                    await Task.Delay(250, cancellationToken);
                }

                logger.LogWarning("Bundled Rspamd runtime did not become ready within {timeout} seconds", timeout.TotalSeconds);
                StopManagedProcess();
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to start bundled Rspamd runtime");
                StopManagedProcess();
            }
        }

        public Task StopAsync(CancellationToken cancellationToken)
        {
            StopManagedProcess();
            IsRunning = false;
            return Task.CompletedTask;
        }

        public void Dispose()
        {
            StopManagedProcess();
        }

        private void StartBundledProcess(string runtimeDir, ServerOptions options)
        {
            var isWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
            string exeName = isWindows ? "rspamd.exe" : "rspamd";
            var exePath = Path.Combine(runtimeDir, "usr", "bin", exeName);
            if (!File.Exists(exePath))
            {
                exePath = Path.Combine(runtimeDir, "usr", "local", "bin", exeName);
            }

            var startInfo = new ProcessStartInfo
            {
                FileName = exePath,
                WorkingDirectory = runtimeDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            var extraArgs = new List<string>();
            if (isWindows)
            {
                // MSBuild publish copies files only, not empty directories, and the
                // default Rspamd config writes its pid/log/state below the bundle root.
                foreach (var dir in new[] { "log", "lib", "run" })
                {
                    Directory.CreateDirectory(Path.Combine(runtimeDir, "var", dir, "rspamd"));
                }
                var windowsLocalD = Path.Combine(runtimeDir, "usr", "local", "etc", "rspamd", "local.d");
                Directory.CreateDirectory(windowsLocalD);
                File.WriteAllText(Path.Combine(windowsLocalD, "worker-controller.inc"), "count = -1;\n");
                File.WriteAllText(Path.Combine(windowsLocalD, "worker-proxy.inc"), "count = -1;\n");
                File.WriteAllText(Path.Combine(windowsLocalD, "worker-fuzzy.inc"), "count = -1;\n");
            }
            else
            {
                var linuxConfig = ConfigureLinuxEnvironment(startInfo, runtimeDir, options);
                extraArgs = linuxConfig.VarArgs;
                // Bundled Linux runtimes are musl or glibc builds. Launch them through the
                // bundled dynamic loader so they also run on hosts with a different libc.
                var loader = FindBundledLoader(runtimeDir);
                if (loader != null)
                {
                    startInfo.FileName = loader;
                    startInfo.ArgumentList.Clear();
                    startInfo.ArgumentList.Add("--library-path");
                    startInfo.ArgumentList.Add(linuxConfig.LibPath);
                    startInfo.ArgumentList.Add(exePath);
                }
            }

            startInfo.ArgumentList.Add("-f");
            startInfo.ArgumentList.Add("-i");
            foreach (var arg in extraArgs)
            {
                startInfo.ArgumentList.Add(arg);
            }

            process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
            process.OutputDataReceived += (_, e) =>
            {
                if (e.Data != null)
                {
                    logger.LogDebug("[rspamd] {line}", e.Data);
                }
            };
            process.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data))
                {
                    logger.LogWarning("[rspamd stderr] {line}", e.Data);
                }
            };
            process.Exited += (_, _) =>
            {
                logger.LogDebug("Bundled Rspamd process exited with code {exitCode}", process?.ExitCode);
                IsRunning = false;
            };

            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
        }

        private static string FindBundledLoader(string runtimeDir)
        {
            foreach (var dir in new[] { Path.Combine(runtimeDir, "lib"), Path.Combine(runtimeDir, "usr", "lib"), Path.Combine(runtimeDir, "lib64") })
            {
                if (!Directory.Exists(dir))
                {
                    continue;
                }
                foreach (var pattern in new[] { "ld-musl-*.so.1", "ld-linux-*.so.*" })
                {
                    var found = Directory.EnumerateFiles(dir, pattern, SearchOption.AllDirectories).FirstOrDefault();
                    if (found != null)
                    {
                        return found;
                    }
                }
            }
            return null;
        }

        private static (string LibPath, List<string> VarArgs) ConfigureLinuxEnvironment(ProcessStartInfo startInfo, string runtimeDir, ServerOptions options)
        {
            string confDir = null;
            foreach (var candidate in new[]
            {
                Path.Combine(runtimeDir, "usr", "local", "etc", "rspamd"),
                Path.Combine(runtimeDir, "etc", "rspamd"),
                Path.Combine(runtimeDir, "usr", "share", "rspamd", "config"),
            })
            {
                if (File.Exists(Path.Combine(candidate, "rspamd.conf")))
                {
                    confDir = candidate;
                    break;
                }
            }
            if (confDir == null)
            {
                confDir = Path.Combine(runtimeDir, "etc", "rspamd");
            }
            string shareDir = Path.Combine(runtimeDir, "usr", "local", "share", "rspamd");
            if (!Directory.Exists(shareDir))
            {
                shareDir = Path.Combine(runtimeDir, "usr", "share", "rspamd");
            }

            // Write Rspamd's run/log/db state and local overrides to a writable per-user directory.
            string stateRoot = GetLinuxStateRoot();
            string runDir = Path.Combine(stateRoot, "run");
            string logDir = Path.Combine(stateRoot, "log");
            string dbDir = Path.Combine(stateRoot, "db");
            string localConfDir = Path.Combine(stateRoot, "conf");
            string localPluginDir = Path.Combine(localConfDir, "local.d");
            Directory.CreateDirectory(runDir);
            Directory.CreateDirectory(logDir);
            Directory.CreateDirectory(dbDir);
            Directory.CreateDirectory(localPluginDir);

            // Only the normal HTTP worker is needed for smtp4dev; disable the extra workers
            // so they do not collide with other Rspamd instances or open unnecessary ports.
            File.WriteAllText(Path.Combine(localPluginDir, "worker-controller.inc"), "count = -1;\n");
            File.WriteAllText(Path.Combine(localPluginDir, "worker-proxy.inc"), "count = -1;\n");
            File.WriteAllText(Path.Combine(localPluginDir, "worker-fuzzy.inc"), "count = -1;\n");
            var logFilePath = Path.Combine(logDir, "rspamd.log").Replace("\\", "/");
            File.WriteAllText(Path.Combine(localPluginDir, "logging.inc"),
                $"type = \"file\";\nfilename = \"{logFilePath}\";\n");

            var vars = new Dictionary<string, string>
            {
                ["CONFDIR"] = confDir,
                ["LOCAL_CONFDIR"] = localConfDir,
                ["SHAREDIR"] = shareDir,
                ["RULESDIR"] = Path.Combine(shareDir, "rules"),
                ["LUALIBDIR"] = Path.Combine(shareDir, "lualib"),
                ["PLUGINSDIR"] = Path.Combine(shareDir, "plugins"),
                ["RUNDIR"] = runDir,
                ["LOGDIR"] = logDir,
                ["DBDIR"] = dbDir,
            };

            foreach (var kv in vars)
            {
                startInfo.Environment[kv.Key] = kv.Value;
            }
            startInfo.Environment["LOCAL_ADDR"] = "127.0.0.1";
            startInfo.Environment["PORT_NORMAL"] = options.RspamdPort.ToString();
            startInfo.Environment["PORT_CONTROLLER"] = (options.RspamdPort + 1).ToString();
            startInfo.Environment["PORT_PROXY"] = (options.RspamdPort + 2).ToString();
            startInfo.Environment["LOG_TYPE"] = "file";
            startInfo.Environment["LOG_FILE"] = Path.Combine(logDir, "rspamd.log");

            var varArgs = new List<string>();
            foreach (var kv in vars)
            {
                varArgs.Add("--var");
                varArgs.Add($"{kv.Key}={kv.Value}");
            }

            var libDirs = new List<string>();
            void AddLibDir(string dir)
            {
                if (Directory.Exists(dir) && !libDirs.Contains(dir))
                {
                    libDirs.Add(dir);
                }
            }

            // Architecture-specific multiarch directories first, then generic ones.
            foreach (var parent in new[] { Path.Combine(runtimeDir, "usr", "lib"), Path.Combine(runtimeDir, "lib"), Path.Combine(runtimeDir, "usr", "lib64"), Path.Combine(runtimeDir, "lib64") })
            {
                if (Directory.Exists(parent))
                {
                    foreach (var sub in Directory.GetDirectories(parent))
                    {
                        AddLibDir(sub);
                    }
                }
            }
            AddLibDir(Path.Combine(runtimeDir, "usr", "lib"));
            AddLibDir(Path.Combine(runtimeDir, "usr", "local", "lib"));
            AddLibDir(Path.Combine(runtimeDir, "lib"));
            AddLibDir(Path.Combine(runtimeDir, "usr", "lib64"));
            AddLibDir(Path.Combine(runtimeDir, "lib64"));

            var existingLdPath = Environment.GetEnvironmentVariable("LD_LIBRARY_PATH");
            if (!string.IsNullOrEmpty(existingLdPath))
            {
                libDirs.Add(existingLdPath);
            }
            string libPath = string.Join(':', libDirs);
            startInfo.Environment["LD_LIBRARY_PATH"] = libPath;
            return (libPath, varArgs);
        }

        private static string GetLinuxStateRoot()
        {
            foreach (var folder in new[] { Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.ApplicationData, Environment.SpecialFolder.UserProfile })
            {
                var path = Environment.GetFolderPath(folder);
                if (!string.IsNullOrWhiteSpace(path) && Path.IsPathRooted(path))
                {
                    return Path.Combine(path, "smtp4dev", "rspamd");
                }
            }
            return Path.Combine(Path.GetTempPath(), "smtp4dev", "rspamd");
        }

        private void StopManagedProcess()
        {
            var p = Interlocked.Exchange(ref process, null);
            if (p == null)
            {
                return;
            }

            try
            {
                if (!p.HasExited)
                {
                    p.Kill(entireProcessTree: true);
                    p.WaitForExit(5000);
                }
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Error stopping bundled Rspamd process");
            }
            finally
            {
                p.Dispose();
            }
        }

        private string FindBundledRuntime()
        {
            var baseDir = AppContext.BaseDirectory;
            var candidates = new[]
            {
                Path.Combine(baseDir, "rspamd"),
                Path.Combine(baseDir, "rspamd-runtime"),
                Path.Combine(baseDir, "rspamd-runtime", "rspamd"),
            };

            var isWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
            var exeName = isWindows ? "rspamd.exe" : "rspamd";

            foreach (var candidate in candidates)
            {
                if (File.Exists(Path.Combine(candidate, "usr", "bin", exeName)) ||
                    File.Exists(Path.Combine(candidate, "usr", "local", "bin", exeName)))
                {
                    return candidate;
                }
            }
            return null;
        }

        private static bool IsLoopbackHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
            {
                return true;
            }
            host = host.Trim();
            return host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                || host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase)
                || host.Equals("::1", StringComparison.OrdinalIgnoreCase)
                || host.Equals("[::1]", StringComparison.OrdinalIgnoreCase)
                || host.Equals("0.0.0.0", StringComparison.OrdinalIgnoreCase)
                || host.Equals("::", StringComparison.OrdinalIgnoreCase);
        }

        private static string NormalizeHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host) || host.Equals("0.0.0.0", StringComparison.OrdinalIgnoreCase) || host.Equals("::", StringComparison.OrdinalIgnoreCase))
            {
                return "127.0.0.1";
            }
            if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            {
                return "127.0.0.1";
            }
            return host.Trim('[', ']');
        }

        private static async Task<bool> IsServerUpAsync(string host, int port, CancellationToken cancellationToken)
        {
            try
            {
                using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(1) };
                using var response = await client.GetAsync($"http://{host}:{port}/ping", cancellationToken).ConfigureAwait(false);
                return response.IsSuccessStatusCode;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return false;
            }
            catch (HttpRequestException)
            {
                return false;
            }
        }
    }
}
