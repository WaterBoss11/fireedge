using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Windows.Forms;
using System.Threading;

[assembly: AssemblyTitle("FoxEdge for Windows")]
[assembly: AssemblyProduct("FoxEdge")]
[assembly: AssemblyVersion("1.4.2.0")]

static class Install {
    static readonly Assembly Source = typeof(Install).Assembly;
    static readonly string Root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FoxEdge", "Desktop");

    static void CheckDirectory(string dir) {
        if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("The FoxEdge folder is a link. Setup stopped.");
    }

    static readonly string[] Files = Source.GetManifestResourceNames()
        .Where(n => n.StartsWith("file.",StringComparison.Ordinal))
        .Select(n => n.Substring(5).Replace('!','/')).OrderBy(n => n,StringComparer.Ordinal).ToArray();

    // SHA-256 of ordinal-sorted relative/path=UPPERCASE_SHA256 lines (UTF-8, LF, no final LF).
    // Only complete, unchanged stable distributions are eligible for automatic cleanup.
    static bool KnownPackage(string folder) {
        string pages=Path.Combine(folder,"Pages");
        CheckDirectory(folder);
        CheckDirectory(pages);
        if (Directory.GetFileSystemEntries(folder).Length+Directory.GetFileSystemEntries(pages).Length != Files.Length+1)
            return false;
        string hash;
        using(var sha=SHA256.Create()) {
            var lines=new System.Collections.Generic.List<string>();
            foreach(string name in Files) {
                string file=Path.Combine(folder,name);
                if(!File.Exists(file) || (File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0 ||
                    new FileInfo(file).Length>16*1024*1024) return false;
                using(var input=File.OpenRead(file))
                    lines.Add(name+"="+BitConverter.ToString(sha.ComputeHash(input)).Replace("-",""));
            }
            byte[] bytes=System.Text.Encoding.UTF8.GetBytes(String.Join("\n",lines));
            hash=BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","");
        }
        switch(hash) {
            case "33B47D419FACC990625B065ECC9162B1029D7A08A02ECADD0B22B8B9FC3DCD28": // 1.2.0
            case "ADC55EE7F1C7A713F8EF84C974165A99CD07E347E3330DF8C0BBC37F0AA5E491": // 1.2.1
            case "1A611FBC9128A62DD9C7C19E6479B5A60E192E650FBBA5ED986A737CC9BAE662": // 1.3.0
            case "F716EEAE7F1B4693E3C0850C02EFF4AEDA6905380F581FA782A15F52366C0382": // 1.3.1
            case "3193D0FD74AABEA4D074873AFAB31DF2D318245AD700A355D0514D6BEA534C54": // 1.4.0
            case "96A45B261DDE28BDDBA61D67B930AB3C28CE35570D9C812EA0A9CEA4E7FCF3E3": // 1.4.1 run 51573547391
            case "C333E8EDC807B8C8198433F5225C239EA3357973D2C93C07B1611C4D94A630C4": // 1.4.1 run 51577657305
            case "9C5B00E9B103BB881208ACB2FC6B723D03095A8A3BAF4134E0C5F81F7A0752D2": // 1.4.1 run 51578026001
                return true;
            default: return false;
        }
    }

    static void CleanBackups(string root) {
        string[] folders;
        try {
            CheckDirectory(root);
            folders=Directory.GetDirectories(root,"backup-*");
        } catch(Exception) { return; }
        foreach(string folder in folders) {
            string name=Path.GetFileName(folder);
            string prefix=name.StartsWith("backup-1.2-",StringComparison.Ordinal)?"backup-1.2-":"backup-";
            Guid id;
            if(!name.StartsWith(prefix,StringComparison.Ordinal) ||
               !Guid.TryParseExact(name.Substring(prefix.Length),"N",out id) || name!=prefix+id.ToString("N")) continue;
            try {
                if(!KnownPackage(folder)) continue;
                // Never recurse. If a file is in use, leave it for the next setup.
                foreach(string file in Files) File.Delete(Path.Combine(folder,file));
                Directory.Delete(Path.Combine(folder,"Pages"));
                Directory.Delete(folder);
            } catch(IOException) {} catch(UnauthorizedAccessException) {}
        }
    }

    // Compatibility with earlier local builds. These backups are kept unless the entire tree matches.
    // Only these files changed since the 1.2.x, 1.3.x and 1.4.0 releases.
    // Every other installed file must match the new package byte for byte.
    static bool KnownPreviousFile(string name, byte[] data) {
        string hash;
        using (var sha = SHA256.Create()) hash = BitConverter.ToString(sha.ComputeHash(data)).Replace("-","");
        switch (name) {
            case "FoxEdge.exe":
                return hash=="6B9C8CFFB05FDE0BC9FE7476DA52C6B266057E7CBDA997109F2695D6DEC873B0" ||
                       hash=="82FBF55DA17F0EFDA6BB3B2B55AD7985A018AC05AF95F6FEEFCBAD28D7B744A3" ||
                       hash=="E1C0E2A48B4FE34F3A921AC8F3F14381D761051B3F9465431CCFB1F83B77C137" ||
                       hash=="B8CD695377404814A5225EC521E839D68BFE6B0745CF9F0A7E292B447549BEC0" ||
                       hash=="596C18780249508D466B799F709C1DDCAF838663FD32B7FE5E6C695BC9B91B66" ||
                       hash=="E8F7ADAD8CD26A9D925972213BE093096B9416BC14680A5F67D90B66EF72D278";
            case "manifest.json": return hash=="A58D19EA197CB4E17641FE5814ECE07F9C64D530F9E4F695D133B8EC08EA8BCF" ||
                                         hash=="4365BC9B0557034D7E1A223611599D3B2DC63DF09FAA26FB807375971E9E04AA" ||
                                         hash=="60B4536BB1CA0D4A236F5E45A6651DC8AB3A9D63047CD4B4A900CDC3AD1AFFA0" ||
                                         hash=="DA38FCE7B191B15297F0EA1DB095CA3955C5693CAB9390B55795E73144887309" ||
                                         hash=="34BB0FF82E1B27650252642ED781FE8DE25F247838F73CE456AD4BAEDE2BF5FA";
            case "app.js": return hash=="97AA19BEAF02BD14D267342066B4D2AF91D2B953B21322D0204960B12EC43650";
            case "address.js": return hash=="2F29FB6CFF6785F92260941BCAAF012CA8D7BE07A36C6DCEC9A1934918C1C638";
            case "popup.js": return hash=="33F99AEF2CCEFAD4AFE4531D8CF7F29080ECF060441948B905E35750C74C0B44";
            case "resume.js": return hash=="A323BB7DA6EE2606D04954F15735E4BCFD1E23570EB6341B7749A52191FDFF7B";
            default: return false;
        }
    }

    static string Extract(string path, bool allowUpgrade=false) {
        string target = Path.GetFullPath(path);
        string parent = Path.GetDirectoryName(target);
        Directory.CreateDirectory(parent);
        CheckDirectory(parent);
        bool existing = Directory.Exists(target);
        bool upgrade = false;
        string folder = existing ? target : Path.Combine(parent, "staging-" + Guid.NewGuid().ToString("N"));
        string pages = Path.Combine(folder, "Pages");
        if (!existing) Directory.CreateDirectory(pages);
        CheckDirectory(folder);
        CheckDirectory(pages);
        string[] names = Source.GetManifestResourceNames().Where(n => n.StartsWith("file.")).ToArray();
        const string changed = "A different copy is already in the installation folder. No files were replaced.";
        if (existing && Directory.GetFileSystemEntries(folder).Length +
            Directory.GetFileSystemEntries(pages).Length != names.Length + 1) throw new IOException(changed);

        bool known=existing && allowUpgrade && KnownPackage(folder);
        foreach (string resource in names) {
            string name = resource.Substring(5);
            bool page = name.StartsWith("Pages!");
            if (page) name = name.Substring(6);
            if (name != Path.GetFileName(name) || name.Contains("..") || name.Contains(":"))
                throw new IOException("Invalid package.");
            string file = Path.Combine(page ? pages : folder,name);
            using (var stream = Source.GetManifestResourceStream(resource)) {
                if (existing) {
                    if (!File.Exists(file) || (File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0 ||
                        new FileInfo(file).Length > Math.Max(stream.Length, 1024*1024)) throw new IOException(changed);
                    using (var expected = new MemoryStream()) {
                        stream.CopyTo(expected);
                        byte[] bytes = File.ReadAllBytes(file);
                        if (!expected.ToArray().SequenceEqual(bytes)) {
                            if (!allowUpgrade || (!known && !KnownPreviousFile(name,bytes))) throw new IOException(changed);
                            upgrade = true;
                        }
                    }
                } else {
                    using (var output = new FileStream(file,FileMode.CreateNew,FileAccess.Write))
                        stream.CopyTo(output);
                }
            }
        }
        if (!existing) Directory.Move(folder,target);
        if (!upgrade) return null;
        string next = Path.Combine(parent,"update-" + Guid.NewGuid().ToString("N"));
        string backup = Path.Combine(parent,"backup-" + Guid.NewGuid().ToString("N"));
        Extract(next);
        Directory.Move(target,backup);
        try { Directory.Move(next,target); }
        catch { Directory.Move(backup,target); throw; }
        return backup;
    }

    static string InstallTo(string root,out string backup,bool wait=false) {
        // Moving the unpacked WebView2 pages changes their ID and hides existing saves.
        string legacy = Path.Combine(root,"1.2.0");
        string app = Path.Combine(root,"App");
        if (!Directory.Exists(app) && Directory.Exists(legacy)) app=legacy;
        string exe = Path.Combine(app,"FoxEdge.exe");
        foreach (var process in Process.GetProcessesByName("FoxEdge")) {
            using (process) {
                string running;
                try { running=process.MainModule.FileName; }
                catch (InvalidOperationException) { continue; }
                catch (System.ComponentModel.Win32Exception) { continue; }
                if (String.Equals(running,exe,StringComparison.OrdinalIgnoreCase)) {
                    if(wait && process.WaitForExit(30000)) continue;
                    while(!process.HasExited) {
                        if(MessageBox.Show("Save your work and close FoxEdge, then click Retry to finish setup.",
                            "FoxEdge Setup",MessageBoxButtons.RetryCancel,MessageBoxIcon.Information)!=DialogResult.Retry)
                            throw new OperationCanceledException();
                    }
                }
            }
        }
        backup=Extract(app,true);
        return exe;
    }

    static void Restore(string exe,string backup) {
        if(backup==null) return;
        string app=Path.GetDirectoryName(exe);
        string failed=Path.Combine(Path.GetDirectoryName(app),"failed-"+Guid.NewGuid().ToString("N"));
        Directory.Move(app,failed);
        try { Directory.Move(backup,app); }
        catch { Directory.Move(failed,app); throw; }
        // Keep the failed installation for diagnosis. Never erase unknown files.
    }

    static void StartAndConfirm(string exe,string backup) {
        string token=Guid.NewGuid().ToString("N");
        using(var ready=new EventWaitHandle(false,EventResetMode.ManualReset,@"Local\FoxEdgeReady-"+token)) {
            Process browser;
            try {
                browser=Process.Start(new ProcessStartInfo(exe,"--setup-ready "+token) {
                    WorkingDirectory=Path.GetDirectoryName(exe),UseShellExecute=false
                });
            } catch { Restore(exe,backup); throw; }
            using(browser) {
                for(int i=0;i<240;i++) {
                    if(ready.WaitOne(250)) {
                        CleanBackups(Path.GetDirectoryName(Path.GetDirectoryName(exe)));
                        return;
                    }
                    if(browser.HasExited) {
                        Restore(exe,backup);
                        throw new IOException(backup==null?"FoxEdge closed before startup completed.":
                            "FoxEdge closed before startup completed. Your previous version was restored.");
                    }
                }
                // A slow browser may still be starting. Do not move its files or remove the backup.
                throw new IOException("FoxEdge has not confirmed startup. Setup kept any previous version in its backup folder.");
            }
        }
    }

    static void Shortcut(string app, string programs) {
        string file = Path.Combine(programs,"FoxEdge Desktop.lnk");
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic link = shell.CreateShortcut(file);
        if (File.Exists(file) && !((string)link.TargetPath).StartsWith(Root + Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))
            return;
        link.TargetPath = app;
        link.Arguments = "";
        link.WorkingDirectory = Path.GetDirectoryName(app);
        link.IconLocation = app + ",0";
        link.Save();
    }

    [STAThread]
    static int Main(string[] args) {
        try {
#if VERIFY
            string temp=Path.GetFullPath(args[0]);
            string backup;
            string root=Path.Combine(temp,"Local");
            string stub=InstallTo(root,out backup);
            if(args.Length==2 && args[1]=="--fail-before-ready") { Restore(stub,backup); return 4; }
            CleanBackups(root);
            Shortcut(stub,temp);
            dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
            dynamic shortcut=shell.CreateShortcut(Path.Combine(temp,"FoxEdge Desktop.lnk"));
            return String.Equals(stub,(string)shortcut.TargetPath,StringComparison.OrdinalIgnoreCase)?0:3;
#else
            if (args.Length == 2 && args[0] == "--extract") {
                Extract(args[1]);
                return 0;
            }
            bool fromBrowser=args.Length==1 && args[0]=="--update";
            if (args.Length != 0 && !fromBrowser) return 2;
            Directory.CreateDirectory(Root);
            CheckDirectory(Path.GetDirectoryName(Root));
            CheckDirectory(Root);
            using(var guard=new FileStream(Path.Combine(Root,"setup.lock"),FileMode.CreateNew,
                      FileAccess.Write,FileShare.None,1,FileOptions.DeleteOnClose)) {
            string backup;
            string exe = InstallTo(Root,out backup,fromBrowser);
            try { Shortcut(exe,Environment.GetFolderPath(Environment.SpecialFolder.Programs)); } catch (Exception) {
                MessageBox.Show("Windows couldn't create the Start shortcut. You can reopen FoxEdge from\n"+exe,"FoxEdge");
            }
            StartAndConfirm(exe,backup);
            }
            return 0;
#endif
        } catch(OperationCanceledException) { return 2; }
        catch(Exception ex) {
            if (args.Length == 0 || (args.Length==1 && args[0]=="--update")) MessageBox.Show(ex.Message,"FoxEdge Setup",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }
}
