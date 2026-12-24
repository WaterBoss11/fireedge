using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Windows.Forms;

[assembly: AssemblyTitle("FoxEdge Preview for Windows")]
[assembly: AssemblyProduct("FoxEdge")]
[assembly: AssemblyVersion("1.4.0.0")]

static class Install {
    static readonly Assembly Source = typeof(Install).Assembly;
    static readonly string Root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FoxEdgePreview", "Desktop");

    static void CheckDirectory(string dir) {
        if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("The FoxEdge folder is a link. Setup stopped.");
    }

    // Only these files changed since the 1.2.x and 1.3.0 releases and local preview.
    // Every other installed file must match the new package byte for byte.
    static bool KnownPreviousFile(string name, byte[] data) {
        string hash;
        using (var sha = SHA256.Create()) hash = BitConverter.ToString(sha.ComputeHash(data)).Replace("-","");
        switch (name) {
            case "FoxEdge.exe":
                return hash=="C947DE05489E6E8F6B15BFACB1B32D36AC7F40050078D81E95730DA6B5CF9AFE" ||
                       hash=="E1C0E2A48B4FE34F3A921AC8F3F14381D761051B3F9465431CCFB1F83B77C137" ||
                       hash=="B8CD695377404814A5225EC521E839D68BFE6B0745CF9F0A7E292B447549BEC0" ||
                       hash=="596C18780249508D466B799F709C1DDCAF838663FD32B7FE5E6C695BC9B91B66" ||
                       hash=="E8F7ADAD8CD26A9D925972213BE093096B9416BC14680A5F67D90B66EF72D278";
            case "manifest.json": return hash=="60B4536BB1CA0D4A236F5E45A6651DC8AB3A9D63047CD4B4A900CDC3AD1AFFA0" ||
                                         hash=="DA38FCE7B191B15297F0EA1DB095CA3955C5693CAB9390B55795E73144887309" ||
                                         hash=="34BB0FF82E1B27650252642ED781FE8DE25F247838F73CE456AD4BAEDE2BF5FA";
            case "address.js": return hash=="08A2B03723014E5703BB0D790FF07C42BF1C0FC838D2CBFCC36F11A1532908C5";
            case "popup.js": return hash=="33F99AEF2CCEFAD4AFE4531D8CF7F29080ECF060441948B905E35750C74C0B44";
            case "resume.js": return hash=="A323BB7DA6EE2606D04954F15735E4BCFD1E23570EB6341B7749A52191FDFF7B";
            default: return false;
        }
    }

    static void Extract(string path, bool allowUpgrade=false) {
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
                            if (!allowUpgrade || !KnownPreviousFile(name,bytes)) throw new IOException(changed);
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
        if (!upgrade) return;
        string next = Path.Combine(parent,"update-" + Guid.NewGuid().ToString("N"));
        string backup = Path.Combine(parent,"backup-" + Guid.NewGuid().ToString("N"));
        Extract(next);
        Directory.Move(target,backup);
        try { Directory.Move(next,target); }
        catch { Directory.Move(backup,target); throw; }
    }

    static string InstallTo(string root) {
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
                if (String.Equals(running,exe,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Close FoxEdge and run setup again. Your open tabs were left alone.");
            }
        }
        Extract(app,true);
        return exe;
    }

    static void Shortcut(string app, string programs) {
        string file = Path.Combine(programs,"FoxEdge Preview.lnk");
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
            string stub=InstallTo(Path.Combine(temp,"Local"));
            Shortcut(stub,temp);
            dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
            dynamic shortcut=shell.CreateShortcut(Path.Combine(temp,"FoxEdge Preview.lnk"));
            return String.Equals(stub,(string)shortcut.TargetPath,StringComparison.OrdinalIgnoreCase)?0:3;
#else
            if (args.Length == 2 && args[0] == "--extract") {
                Extract(args[1]);
                return 0;
            }
            if (args.Length != 0) return 2;
            string exe = InstallTo(Root);
            try { Shortcut(exe,Environment.GetFolderPath(Environment.SpecialFolder.Programs)); } catch (Exception) {
                MessageBox.Show("Windows couldn't create the Start shortcut. You can reopen FoxEdge from\n"+exe,"FoxEdge");
            }
            Process.Start(new ProcessStartInfo(exe) { WorkingDirectory = Path.GetDirectoryName(exe), UseShellExecute = false });
            return 0;
#endif
        } catch(Exception ex) {
            if (args.Length == 0) MessageBox.Show(ex.Message,"FoxEdge Setup",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }
}
