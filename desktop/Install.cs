using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("FoxEdge for Windows")]
[assembly: AssemblyProduct("FoxEdge")]
[assembly: AssemblyVersion("1.2.0.0")]

static class Install {
    static readonly Assembly Source = typeof(Install).Assembly;
    static readonly string Root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FoxEdge", "Desktop");

    static void CheckDirectory(string dir) {
        if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("The FoxEdge folder is a link. Setup stopped.");
    }

    static void Extract(string path) {
        string target = Path.GetFullPath(path);
        string parent = Path.GetDirectoryName(target);
        Directory.CreateDirectory(parent);
        CheckDirectory(parent);
        bool existing = Directory.Exists(target);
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
                        new FileInfo(file).Length != stream.Length) throw new IOException(changed);
                    using (var expected = new MemoryStream()) {
                        stream.CopyTo(expected);
                        if (!expected.ToArray().SequenceEqual(File.ReadAllBytes(file))) throw new IOException(changed);
                    }
                } else {
                    using (var output = new FileStream(file,FileMode.CreateNew,FileAccess.Write))
                        stream.CopyTo(output);
                }
            }
        }
        if (!existing) Directory.Move(folder,target);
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
            string app=Path.Combine(temp,"Local","1.2.0");
            Extract(app);
            string stub=Path.Combine(app,"FoxEdge.exe");
            Shortcut(stub,temp);
            dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
            dynamic shortcut=shell.CreateShortcut(Path.Combine(temp,"FoxEdge Desktop.lnk"));
            return String.Equals(stub,(string)shortcut.TargetPath,StringComparison.OrdinalIgnoreCase)?0:3;
#else
            if (args.Length == 2 && args[0] == "--extract") {
                Extract(args[1]);
                return 0;
            }
            if (args.Length != 0) return 2;
            string path = Path.Combine(Root,"1.2.0");
            Extract(path);
            string exe = Path.Combine(path,"FoxEdge.exe");
            try { Shortcut(exe,Environment.GetFolderPath(Environment.SpecialFolder.Programs)); } catch (Exception) {
                MessageBox.Show("Windows couldn't create the Start shortcut. You can reopen FoxEdge from\n"+exe,"FoxEdge");
            }
            Process.Start(new ProcessStartInfo(exe) { WorkingDirectory = path, UseShellExecute = false });
            return 0;
#endif
        } catch(Exception ex) {
            if (args.Length == 0) MessageBox.Show(ex.Message,"FoxEdge Setup",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }
}
