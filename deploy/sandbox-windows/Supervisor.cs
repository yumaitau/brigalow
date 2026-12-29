// Tries exactly one PowerShell script on Windows, says what it did, and exits. It reports what happened; Brigalow decides
// what that means. The script runs as an ordinary user that can't read or stop this process.
//
// Windows doesn't let a container trace its own kernel, as the Linux sandbox does. This uses what PowerShell says about
// each command, a job object for processes, and watches files and connections. It can miss something that's over in an instant.
using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

static class Supervisor
{
    const int Port = 8088, MostBytes = 20 * 1048576, MostEvents = 500, MostCommands = 200, Idle = 900;
    const string User = "sample", Work = @"C:\sample";
    static readonly int RunSeconds = Math.Max(1, int.Parse(Environment.GetEnvironmentVariable("SANDBOX_RUN_SECONDS") ?? "45"));
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 64 * 1048576 };

    static int Main(string[] args)
    {
        if (args.Length > 1 && args[0] == "--try")
        {
            // Only for this image's own tests. Real scripts each get a new container.
            var account = new Account();
            foreach (var path in args.Skip(1)) Console.WriteLine(Json.Serialize(account.Run(File.ReadAllBytes(path), Path.GetExtension(path).ToLowerInvariant())));
            return 0;
        }
        var token = Environment.GetEnvironmentVariable("SANDBOX_TOKEN") ?? "";
        Environment.SetEnvironmentVariable("SANDBOX_TOKEN", null);
        if (token.Length < 32) { Console.Error.WriteLine("SANDBOX_TOKEN must be at least 32 characters"); return 1; }
        new Timer(_ => Environment.Exit(0), null, Idle * 1000, Timeout.Infinite);
        Serve(Encoding.UTF8.GetBytes("Bearer " + token));
        // It has answered, and won't answer again. Give the answer time to arrive before the container stops.
        Thread.Sleep(2000);
        return 0;
    }

    static void Serve(byte[] expected)
    {
        var listener = new HttpListener();
        listener.Prefixes.Add("http://+:" + Port + "/");
        listener.Start();
        var used = 0;
        var done = new ManualResetEvent(false);
        ThreadPool.QueueUserWorkItem(_ =>
        {
            while (true)
            {
                HttpListenerContext c;
                try { c = listener.GetContext(); } catch (HttpListenerException) { return; }
                ThreadPool.QueueUserWorkItem(__ =>
                {
                    try
                    {
                        if (c.Request.HttpMethod == "GET") { Reply(c, c.Request.RawUrl == "/healthz" ? 200 : 404, new Hashtable()); return; }
                        var given = Encoding.UTF8.GetBytes(c.Request.Headers["authorization"] ?? "");
                        if (c.Request.HttpMethod != "POST" || c.Request.RawUrl != "/windows" || !Same(given, expected)) { Reply(c, 404, new Hashtable()); return; }
                        if (c.Request.ContentLength64 <= 0 || c.Request.ContentLength64 > MostBytes * 4L / 3 + 4096) { Reply(c, 413, new Hashtable()); return; }
                        if (Interlocked.Exchange(ref used, 1) != 0) { Reply(c, 409, new Hashtable()); return; }
                        try { Reply(c, 200, Answer(new StreamReader(c.Request.InputStream, Encoding.UTF8).ReadToEnd())); }
                        catch (Exception e)
                        {
                            // Any failure is reported as a failure, never as clean.
                            Console.WriteLine("run failed: " + e.GetType().Name + " " + e.Message);
                            Reply(c, 500, new Hashtable { { "error", "run_failed" } });
                        }
                        finally { done.Set(); }
                    }
                    catch (Exception e) { Console.WriteLine("answer failed: " + e.GetType().Name); }
                });
            }
        });
        done.WaitOne();
    }

    static bool Same(byte[] a, byte[] b)
    {
        var different = a.Length ^ b.Length;
        for (var i = 0; i < a.Length; i++) different |= a[i] ^ b[i % b.Length];
        return different == 0;
    }

    static void Reply(HttpListenerContext c, int status, object value)
    {
        var body = Encoding.UTF8.GetBytes(Json.Serialize(value));
        c.Response.StatusCode = status;
        c.Response.ContentType = "application/json";
        c.Response.ContentLength64 = body.Length;
        c.Response.OutputStream.Write(body, 0, body.Length);
        c.Response.Close();
    }

    static object Answer(string text)
    {
        var request = Json.Deserialize<Dictionary<string, object>>(text);
        var name = request["name"] as string; var nonce = request["nonce"] as string; var raw = request["content"] as string;
        if (!(request["version"] is int) || (int)request["version"] != 1 || string.IsNullOrEmpty(name) || name.Length > 256 || string.IsNullOrEmpty(nonce) || nonce.Length > 256 || raw == null)
            throw new InvalidDataException("input");
        var ending = name.Substring(Math.Max(0, name.LastIndexOf('.'))).ToLowerInvariant();
        var content = Convert.FromBase64String(raw);
        if ((ending != ".ps1" && ending != ".psm1") || content.Length == 0 || content.Length > MostBytes) throw new InvalidDataException("input");
        string hash;
        using (var sha = SHA256.Create()) hash = string.Concat(sha.ComputeHash(content).Select(b => b.ToString("x2")));
        return new Dictionary<string, object> { { "version", 1 }, { "nonce", nonce }, { "sha256", hash }, { "windows", new Account().Run(content, ending) } };
    }

    // ---- What was seen

    sealed class Seen
    {
        readonly HashSet<string> known = new HashSet<string>();
        readonly List<object> events = new List<object>();
        readonly Dictionary<string, int> folders = new Dictionary<string, int>();
        public void Add(string kind, string detail)
        {
            detail = Short(detail, 300);
            lock (events)
            {
                // A hundred files in one folder say enough. One somewhere else still needs a place.
                if (kind != "network" && kind != "process")
                {
                    string folder = detail.Substring(0, detail.LastIndexOf('\\') + 1);
                    int so_far;
                    folders.TryGetValue(folder, out so_far);
                    if (so_far >= 100) return;
                    if (events.Count < MostEvents - 200 && !known.Contains(kind + "\n" + detail)) folders[folder] = so_far + 1;
                }
                // The last hundred places are only for connections, and the hundred before them for those and programs. So hundreds
                // of one kind can't push the others off the end.
                if (events.Count < (kind == "network" ? MostEvents : kind == "process" ? MostEvents - 100 : MostEvents - 200) && known.Add(kind + "\n" + detail))
                    events.Add(new Dictionary<string, object> { { "kind", kind }, { "detail", detail } });
            }
        }
        public object[] All() { lock (events) return events.ToArray(); }
    }
    static string Short(string text, int most)
    {
        text = Regex.Replace(text ?? "", @"\s+", " ").Trim();
        return text.Length <= most ? text : text.Substring(0, most - 1) + "\u2026";
    }

    /// The ordinary account scripts run as. Windows sets things up the first time an account signs in, looks something up or
    /// starts a program. That isn't any script's doing, so it all happens before anyone looks.
    sealed class Account
    {
        const string Shell = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ";
        // Only this process ever knows it. `net user` asks a question about anything over 14 characters.
        readonly string password = "A1!" + Guid.NewGuid().ToString("N").Substring(0, 11);
        readonly SecurityIdentifier sid;
        public Account()
        {
            Tool("net.exe", "user " + User + " " + password + " /add");
            sid = (SecurityIdentifier)new NTAccount(Environment.MachineName, User).Translate(typeof(SecurityIdentifier));
            using (var service = new ServiceController("seclogon"))
                if (service.Status != ServiceControllerStatus.Running) { service.Start(); service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30)); }
            Directory.CreateDirectory(Work);
            Tool("icacls.exe", Work + " /inheritance:r /grant *S-1-5-32-544:(OI)(CI)F /grant *S-1-5-18:(OI)(CI)F /grant *" + sid.Value + ":(OI)(CI)RX /q");
            // Every Windows program needs a desktop, even one nobody can see. This process has no windows on it to interfere with.
            var descriptor = new System.Security.AccessControl.RawSecurityDescriptor("D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;" + sid.Value + ")");
            var access = new byte[descriptor.BinaryLength]; var part = 4;
            descriptor.GetBinaryForm(access, 0);
            Check(Native.SetUserObjectSecurity(Native.GetProcessWindowStation(), ref part, access));
            Check(Native.SetUserObjectSecurity(Native.GetThreadDesktop(Native.GetCurrentThreadId()), ref part, access));
            int? code; bool late;
            Start(Shell + "-Command \"Get-Date; Get-Service EventLog; Get-HotFix; Get-LocalGroup; Get-CimInstance Win32_OperatingSystem; Get-Acl C:\\Windows; Start-Process cmd.exe '/c exit' -WindowStyle Hidden -Wait; exit 0\"", sid, password, 180, null, null, out code, out late);
            if (late || code != 0) throw new InvalidOperationException("the script's account couldn't start PowerShell: " + code);
            Thread.Sleep(1000);
        }
        public object Run(byte[] content, string ending)
        {
            var script = Work + @"\sample" + ending;
            File.WriteAllBytes(script, content);
            var seen = new Seen();
            int? code; bool timedOut;
            ICollection<int> processes;
            using (var trace = new Trace())
            {
                using (new Files(seen, sid))
                {
                    processes = Start(Shell + (ending == ".ps1" ? "-File " + script : "-Command \"Import-Module " + script + " -ErrorAction Stop\""), sid, password, RunSeconds, seen, new Connections(seen), out code, out timedOut);
                    // Windows passes on changes to files a moment later.
                    Thread.Sleep(1500);
                }
                trace.Stop();
                List<string> commands, tried;
                Commands(trace.Read(4103, processes), out commands, out tried);
                // Names it tried to look up show where it wanted to go, even though nothing answers here. Its own computer isn't
                // anywhere else.
                foreach (var name in trace.Read(3006, processes).Select(e => Convert.ToString(e[0]).TrimEnd('.')))
                    if (!name.Equals("localhost", StringComparison.OrdinalIgnoreCase) && !name.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase)) seen.Add("network", "DNS lookup of " + name);
                return new Dictionary<string, object>
                {
                    { "completed", !timedOut && code != null }, { "timed_out", timedOut }, { "exit_code", timedOut ? null : (object)code },
                    { "events", seen.All() }, { "commands", commands }, { "tried", tried }, { "system", Edition() },
                };
            }
        }
    }

    /// Such as "Windows Server 2022 Datacenter, build 20348.6016". Windows gives programs an old version number if they ask it.
    static string Edition()
    {
        using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
            return Short(key.GetValue("ProductName") + ", build " + key.GetValue("CurrentBuild") + "." + key.GetValue("UBR"), 100);
    }

    static void Tool(string name, string arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, name), arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
        using (var p = Process.Start(start))
        {
            p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            if (p.ExitCode != 0) throw new InvalidOperationException(name + " " + p.ExitCode);
        }
    }

    // ---- Files

    sealed class Files : IDisposable
    {
        static readonly Regex Noise = new Regex(
            @"^C:\\(sample|supervisor)(\\|$)|^C:\\Users\\" + User + @"\\(NTUSER\.DAT|AppData\\Local\\(Microsoft\\(Windows|CLR_v4\.0|PowerShell)(\\|$)|Temp\\__PSScriptPolicyTest_|Temp$|Microsoft$)|AppData\\Roaming\\Microsoft\\Protect(\\|$))",
            RegexOptions.IgnoreCase);
        static readonly Regex Shared = new Regex(@"^C:\\(Windows|ProgramData|Program Files|\$|System Volume|Users\\(?!" + User + @"\\|Public\\))", RegexOptions.IgnoreCase);
        readonly FileSystemWatcher watcher;
        readonly BlockingCollection<Tuple<string, string>> queue = new BlockingCollection<Tuple<string, string>>();
        readonly HashSet<string> made = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Thread reader;
        public Files(Seen seen, SecurityIdentifier sid)
        {
            watcher = new FileSystemWatcher(@"C:\") { IncludeSubdirectories = true, InternalBufferSize = 65536, NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite };
            watcher.Created += (_, e) => queue.Add(Tuple.Create("file_write", e.FullPath));
            watcher.Changed += (_, e) => queue.Add(Tuple.Create("file_change", e.FullPath));
            watcher.Renamed += (_, e) => queue.Add(Tuple.Create("file_write", e.FullPath));
            watcher.Deleted += (_, e) => queue.Add(Tuple.Create("file_delete", e.FullPath));
            watcher.Error += (_, e) => seen.Add("file_write", "more files than could be counted");
            reader = new Thread(() =>
            {
                foreach (var change in queue.GetConsumingEnumerable())
                {
                    var path = change.Item2;
                    if (Noise.IsMatch(path) || (change.Item1 == "file_change" && Directory.Exists(path))) continue;
                    // Windows keeps its own logs and settings all the time. There, only what the script's account owns counts.
                    if (Shared.IsMatch(path) && !made.Contains(path) && !Owned(path, sid)) continue;
                    if (change.Item1 != "file_delete") made.Add(path);
                    seen.Add(change.Item1 == "file_delete" ? "file_delete" : "file_write", path);
                }
            }) { IsBackground = true };
            reader.Start();
            watcher.EnableRaisingEvents = true;
        }
        static bool Owned(string path, SecurityIdentifier sid)
        {
            try { return sid.Equals(File.GetAccessControl(path, System.Security.AccessControl.AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))); }
            catch (Exception) { return false; }
        }
        public void Dispose()
        {
            watcher.EnableRaisingEvents = false;
            queue.CompleteAdding();
            reader.Join(10000);
            watcher.Dispose();
        }
    }

    // ---- Connections

    sealed class Connections
    {
        readonly Seen seen;
        public Connections(Seen seen) { this.seen = seen; }
        /// Everything these processes are connected to, or trying to reach. Nothing gets out, so a try lasts for seconds.
        public void Look(ICollection<int> processes)
        {
            foreach (var family in new[] { 2, 23 })
            {
                var size = 0;
                Native.GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 5, 0);
                var table = Marshal.AllocHGlobal(size += 4096);
                try
                {
                    if (Native.GetExtendedTcpTable(table, ref size, false, family, 5, 0) != 0) continue;
                    var six = family == 23; var row = six ? 56 : 24;
                    for (int i = 0, n = Marshal.ReadInt32(table); i < n; i++)
                    {
                        var at = IntPtr.Add(table, 4 + i * row);
                        var state = Marshal.ReadInt32(at, six ? 48 : 0);
                        if (state == 2 || !processes.Contains(Marshal.ReadInt32(at, six ? 52 : 20))) continue; // 2 is only listening
                        var bytes = new byte[six ? 16 : 4];
                        Marshal.Copy(IntPtr.Add(at, six ? 24 : 12), bytes, 0, bytes.Length);
                        var address = new IPAddress(bytes);
                        var port = (ushort)IPAddress.NetworkToHostOrder((short)Marshal.ReadInt32(at, six ? 44 : 16));
                        if (!IPAddress.IsLoopback(address) && port != 0) seen.Add("network", address + " port " + port);
                    }
                }
                finally { Marshal.FreeHGlobal(table); }
            }
        }
    }

    // ---- The process

    /// Runs one command line as the sample's account, in a job it can't leave, and ends everything it started.
    static ICollection<int> Start(string command, SecurityIdentifier sid, string password, int seconds, Seen seen, Connections connections, out int? code, out bool timedOut)
    {
        var job = Native.CreateJobObject(IntPtr.Zero, null);
        var port = Native.CreateIoCompletionPort(new IntPtr(-1), IntPtr.Zero, UIntPtr.Zero, 1);
        if (job == IntPtr.Zero || port == IntPtr.Zero) throw new Win32Exception();
        var link = new Native.JobPort { Key = job, Port = port };
        Check(Native.SetInformationJobObject(job, 7, ref link, Marshal.SizeOf(typeof(Native.JobPort))));
        var limits = new Native.JobLimits();
        limits.Basic.LimitFlags = 0x2000 | 0x8 | 0x200; // end with the job, how many processes, how much memory
        limits.Basic.ActiveProcessLimit = 64;
        limits.JobMemoryLimit = new UIntPtr(2048UL * 1048576);
        Check(Native.SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(Native.JobLimits))));
        var startup = new Native.StartupInfo { cb = Marshal.SizeOf(typeof(Native.StartupInfo)) };
        Native.ProcessInformation made;
        // With no environment given, Windows makes the account's own, so nothing of ours is passed on.
        Check(Native.CreateProcessWithLogonW(User, ".", password, 1, null, new StringBuilder(command), 0x4 | 0x08000000, IntPtr.Zero, @"C:\Users\Public", ref startup, out made));
        var processes = new ConcurrentDictionary<int, bool>();
        try
        {
            Check(Native.AssignProcessToJobObject(job, made.Process));
            processes[made.Id] = true;
            var over = false; var looks = 0;
            var before = new HashSet<int>(Others(sid, processes, new HashSet<int>()));
            var watcher = new Thread(() =>
            {
                while (!Volatile.Read(ref over))
                {
                    uint message; UIntPtr key; IntPtr id;
                    while (Native.GetQueuedCompletionStatus(port, out message, out key, out id, 10))
                    {
                        if (message != 6 || seen == null || !processes.TryAdd((int)id, true)) continue; // 6 is a new process
                        var what = Describe((int)id);
                        if (what == null) seen.Add("process", "a program that ended straight away");
                        else if (!what.StartsWith(@"\??\C:\Windows\system32\conhost.exe", StringComparison.OrdinalIgnoreCase)) seen.Add("process", what);
                    }
                    // Asking a Windows service to start a program puts it outside the job, but it's still the same account's.
                    if (seen != null && ++looks % 20 == 0)
                        foreach (var extra in Others(sid, processes, before))
                        {
                            var what = Describe(extra) ?? "a program that ended straight away";
                            if (processes.TryAdd(extra, true) && what.IndexOf("conhost.exe", StringComparison.OrdinalIgnoreCase) < 0) seen.Add("process", what);
                        }
                    if (connections != null) connections.Look(processes.Keys);
                }
            }) { IsBackground = true };
            watcher.Start();
            Native.ResumeThread(made.Thread);
            timedOut = Native.WaitForSingleObject(made.Process, (uint)seconds * 1000) != 0;
            uint exit;
            code = !timedOut && Native.GetExitCodeProcess(made.Process, out exit) ? (int?)unchecked((int)exit) : null;
            Thread.Sleep(200);
            Volatile.Write(ref over, true);
            watcher.Join(5000);
            return processes.Keys.ToList();
        }
        finally
        {
            // Nothing the script started may outlive it.
            Native.TerminateProcess(made.Process, 1);
            Native.TerminateJobObject(job, 1);
            foreach (var extra in Others(sid, new Dictionary<int, bool>(), new HashSet<int>()))
            {
                var left = Native.OpenProcess(1, false, extra);
                if (left != IntPtr.Zero) { Native.TerminateProcess(left, 1); Native.CloseHandle(left); }
            }
            Native.CloseHandle(made.Thread); Native.CloseHandle(made.Process); Native.CloseHandle(job); Native.CloseHandle(port);
        }
    }
    static void Check(bool worked) { if (!worked) throw new Win32Exception(); }

    /// The account's processes that aren't known about yet.
    static List<int> Others(SecurityIdentifier sid, IDictionary<int, bool> known, HashSet<int> before)
    {
        var found = new List<int>();
        foreach (var process in Process.GetProcesses())
            using (process)
            {
                if (known.ContainsKey(process.Id) || before.Contains(process.Id)) continue;
                var handle = Native.OpenProcess(0x1000, false, process.Id); IntPtr token;
                if (handle == IntPtr.Zero) continue;
                try
                {
                    if (!Native.OpenProcessToken(handle, 8, out token)) continue;
                    using (var who = new WindowsIdentity(token)) if (sid.Equals(who.User)) found.Add(process.Id);
                    Native.CloseHandle(token);
                }
                catch (Exception) { } // It ended meanwhile.
                finally { Native.CloseHandle(handle); }
            }
        return found;
    }

    /// A process's command line, if it's still there to ask about.
    static string Describe(int id)
    {
        var process = Native.OpenProcess(0x1000, false, id);
        if (process == IntPtr.Zero) return null;
        var memory = Marshal.AllocHGlobal(70000);
        try
        {
            int used;
            if (Native.NtQueryInformationProcess(process, 60, memory, 70000, out used) == 0)
            {
                var line = Marshal.PtrToStringUni(Marshal.ReadIntPtr(memory, 8), (ushort)Marshal.ReadInt16(memory) / 2);
                if (!string.IsNullOrWhiteSpace(line)) return line;
            }
            var path = new StringBuilder(1024); var length = path.Capacity;
            return Native.QueryFullProcessImageName(process, 0, path, ref length) ? path.ToString() : null;
        }
        finally { Marshal.FreeHGlobal(memory); Native.CloseHandle(process); }
    }

    // ---- What PowerShell says

    /// Records what programs say about themselves to Windows. The event log would do this too, but in a container it loses
    /// everything an ordinary account says. The script can't read or stop this.
    sealed class Trace : IDisposable
    {
        const string Name = "brigalow", Kept = @"C:\supervisor\run.etl";
        static readonly string[] Sources = { "{a0c1853b-5c40-4b15-8766-3cf1c58f985a}", "{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}" }; // PowerShell, and looking up names
        bool stopped;
        public Trace()
        {
            File.Delete(Kept);
            Tool("logman.exe", "create trace " + Name + " -o " + Kept + " -ow -bs 256 -nb 16 256 -ets -p " + Sources[0] + " 0xffffffffffffffff 0xff");
            Tool("logman.exe", "update trace " + Name + " -ets -p " + Sources[1] + " 0xffffffffffffffff 0xff");
        }
        public void Stop() { if (!stopped) Tool("logman.exe", "stop " + Name + " -ets"); stopped = true; }
        public void Dispose() { Stop(); }
        /// The values in each event of one kind that came from these processes.
        public List<object[]> Read(int kind, ICollection<int> processes)
        {
            var found = new List<object[]>();
            using (var reader = new EventLogReader(new EventLogQuery(Kept, PathType.FilePath)))
                for (var e = reader.ReadEvent(); e != null; e = reader.ReadEvent())
                    using (e)
                        if (e.Id == kind && e.ProcessId != null && processes.Contains(e.ProcessId.Value) && e.Properties.Count > 0)
                            found.Add(e.Properties.Select(p => p.Value).ToArray());
            return found;
        }
    }

    static readonly Regex Entry = new Regex(@"^(CommandInvocation|ParameterBinding|TerminatingError|NonTerminatingError)\((.*?)\): (.*)$", RegexOptions.Singleline);
    static readonly Regex Given = new Regex("^name=\"(.*?)\"; value=\"(.*)\"$", RegexOptions.Singleline);
    /// Things PowerShell does for itself, and the script starting.
    static readonly HashSet<string> Plumbing = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Out-Default", "Out-Host", "Out-LineOutput", "Format-Default", "Set-StrictMode", "sample.ps1" };

    /// Every command that ran, with what it was given and any error. `tried` has the names of those that ran with no error.
    static void Commands(List<object[]> events, out List<string> commands, out List<string> tried)
    {
        var said = new List<string>(); var known = new HashSet<string>();
        var worked = new SortedSet<string>(StringComparer.OrdinalIgnoreCase); var failed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var more = false;
        foreach (var e in events.Where(e => e.Length > 2))
        {
            var parts = new List<Tuple<string, StringBuilder>>();
            // A value can have several lines, so a line that doesn't start an entry carries on the last one.
            var entries = new List<string>();
            foreach (var line in ((e[2] as string) ?? "").Split('\n').Select(l => l.TrimEnd('\r')))
                if (Entry.IsMatch(line) || entries.Count == 0) entries.Add(line); else entries[entries.Count - 1] += "\n" + line;
            var first = true;
            foreach (var match in entries.Select(l => Entry.Match(l)).Where(m => m.Success))
            {
                var name = match.Groups[2].Value;
                // A script can print text that looks like an entry, but the start of an event is always PowerShell's own. So only
                // the command there counts as tried. Anything can count as failed, because that's only ever stricter.
                var sure = first && entries[0].StartsWith("CommandInvocation(", StringComparison.Ordinal);
                first = false;
                if (Plumbing.Contains(name)) continue;
                var part = parts.LastOrDefault(p => p.Item1 == name);
                if (match.Groups[1].Value == "CommandInvocation") { parts.Add(Tuple.Create(name, new StringBuilder(name))); if (sure) worked.Add(name); continue; }
                if (part == null) continue;
                if (match.Groups[1].Value != "ParameterBinding") { failed.Add(name); part.Item2.Append(" (error: " + Short(match.Groups[3].Value.Trim().Trim('"'), 120) + ")"); continue; }
                var given = Given.Match(match.Groups[3].Value);
                // What came down the pipeline is the last command's answer, and there can be thousands of them.
                if (given.Success && given.Groups[1].Value != "InputObject") part.Item2.Append(" -" + given.Groups[1].Value + " " + Short(given.Groups[2].Value, 120));
            }
            foreach (var part in parts)
            {
                var text = Short(part.Item2.ToString(), 300);
                if (text == "Import-Module -ErrorAction Stop -Name " + Work + @"\sample.psm1" || text == "Import-Module -Name " + Work + @"\sample.psm1 -ErrorAction Stop") continue;
                // Some of Windows' own modules set these up as they load.
                if (text.StartsWith("Set-Alias ", StringComparison.Ordinal) && text.EndsWith(" -Option ReadOnly, AllScope -ErrorAction SilentlyContinue", StringComparison.Ordinal)) continue;
                if (!known.Add(text)) continue;
                if (said.Count < MostCommands - 1) said.Add(text); else more = true;
            }
        }
        if (more) said.Add("(It ran more commands than fit here.)");
        commands = said;
        tried = worked.Where(n => !failed.Contains(n)).Take(MostCommands).ToList();
    }

    static class Native
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct StartupInfo { public int cb; public string a, b, c; public int d, e, f, g, h, i, j, k; public short l, m; public IntPtr n, o, p, q; }
        [StructLayout(LayoutKind.Sequential)]
        public struct ProcessInformation { public IntPtr Process, Thread; public int Id, ThreadId; }
        [StructLayout(LayoutKind.Sequential)]
        public struct JobPort { public IntPtr Key, Port; }
        [StructLayout(LayoutKind.Sequential)]
        public struct BasicLimits { public long PerProcess, PerJob; public uint LimitFlags; public UIntPtr Least, Most; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint Priority, Scheduling; }
        [StructLayout(LayoutKind.Sequential)]
        public struct JobLimits { public BasicLimits Basic; public ulong a, b, c, d, e, f; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcess, PeakJob; }
        [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool CreateProcessWithLogonW(string user, string domain, string password, int flags, string application, StringBuilder command, int creation, IntPtr environment, string folder, ref StartupInfo startup, out ProcessInformation made);
        [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr CreateJobObject(IntPtr security, string name);
        [DllImport("kernel32", SetLastError = true)] public static extern bool SetInformationJobObject(IntPtr job, int kind, ref JobPort value, int size);
        [DllImport("kernel32", SetLastError = true)] public static extern bool SetInformationJobObject(IntPtr job, int kind, ref JobLimits value, int size);
        [DllImport("kernel32", SetLastError = true)] public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32", SetLastError = true)] public static extern bool TerminateJobObject(IntPtr job, uint code);
        [DllImport("kernel32", SetLastError = true)] public static extern bool TerminateProcess(IntPtr process, uint code);
        [DllImport("kernel32", SetLastError = true)] public static extern IntPtr CreateIoCompletionPort(IntPtr file, IntPtr port, UIntPtr key, uint threads);
        [DllImport("kernel32", SetLastError = true)] public static extern bool GetQueuedCompletionStatus(IntPtr port, out uint message, out UIntPtr key, out IntPtr value, uint wait);
        [DllImport("kernel32", SetLastError = true)] public static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32", SetLastError = true)] public static extern uint WaitForSingleObject(IntPtr handle, uint wait);
        [DllImport("kernel32", SetLastError = true)] public static extern bool GetExitCodeProcess(IntPtr process, out uint code);
        [DllImport("kernel32", SetLastError = true)] public static extern IntPtr OpenProcess(int access, bool inherit, int id);
        [DllImport("kernel32", SetLastError = true)] public static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder path, ref int length);
        [DllImport("kernel32")] public static extern int GetCurrentThreadId();
        [DllImport("user32", SetLastError = true)] public static extern IntPtr GetProcessWindowStation();
        [DllImport("user32", SetLastError = true)] public static extern IntPtr GetThreadDesktop(int thread);
        [DllImport("user32", SetLastError = true)] public static extern bool SetUserObjectSecurity(IntPtr thing, ref int part, byte[] descriptor);
        [DllImport("advapi32", SetLastError = true)] public static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);
        [DllImport("ntdll")] public static extern int NtQueryInformationProcess(IntPtr process, int kind, IntPtr value, int size, out int used);
        [DllImport("iphlpapi")] public static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int kind, int reserved);
    }
}
