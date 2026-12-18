using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("FoxEdge Setup")]
[assembly: AssemblyProduct("FoxEdge")]
[assembly: AssemblyVersion("1.1.0.0")]

internal sealed class Setup : Form {
    static readonly Assembly Source = typeof(Setup).Assembly;
    static readonly string Destination = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FoxEdge", "Combined");
    static readonly Color Rose = Color.FromArgb(255, 143, 104);
    static readonly Color Muted = Color.FromArgb(194, 191, 202);

    static byte[] Resource(string name) {
        using (var stream = Source.GetManifestResourceStream("payload." + name))
        using (var bytes = new MemoryStream()) {
            stream.CopyTo(bytes);
            return bytes.ToArray();
        }
    }

    // Publish the complete folder in one rename. Never merge with unknown scripts.
    static void Install(string destination) {
        string target = Path.GetFullPath(destination);
        string parent = Path.GetDirectoryName(target);
        Directory.CreateDirectory(parent);
        if ((File.GetAttributes(parent) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Choose a local folder without a directory link.");
        var names = Source.GetManifestResourceNames().Where(n => n.StartsWith("payload."))
            .Select(n => n.Substring(8)).ToArray();
        if (!names.Contains("manifest.json") || names.Any(n => Path.GetFileName(n) != n))
            throw new IOException("The setup package is incomplete.");
        if (Directory.Exists(target)) {
            string message = "This folder contains a different copy. Nothing was overwritten.\n" + target;
            if ((File.GetAttributes(target) & FileAttributes.ReparsePoint) != 0 ||
                Directory.GetFileSystemEntries(target).Length != names.Length) throw new IOException(message);
            foreach (string name in names) {
                string file = Path.Combine(target, name);
                byte[] expected = Resource(name);
                if (!File.Exists(file) || (File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0 ||
                    new FileInfo(file).Length != expected.Length || !File.ReadAllBytes(file).SequenceEqual(expected))
                    throw new IOException(message);
            }
            return;
        }
        string stage = Path.Combine(parent, "FoxEdge-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stage);
        foreach (string name in names) {
            using (var f = new FileStream(Path.Combine(stage,name), FileMode.CreateNew, FileAccess.Write)) {
                byte[] bytes = Resource(name);
                f.Write(bytes,0,bytes.Length);
            }
        }
        Directory.Move(stage, target);
    }

    static void OpenEdge(string url) {
        foreach (var location in new[] { Environment.SpecialFolder.ProgramFilesX86,
            Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.LocalApplicationData }) {
            string edge = Path.Combine(Environment.GetFolderPath(location), "Microsoft", "Edge", "Application", "msedge.exe");
            if (File.Exists(edge)) {
                Process.Start(new ProcessStartInfo(edge, url) { UseShellExecute = false });
                return;
            }
        }
        throw new IOException("Open Microsoft Edge manually and go to " + url);
    }

    Label Line(string text, int x, int y, int w, int h, float size, Color color, bool bold = false) {
        var label = new Label { Text = text, Bounds = new Rectangle(x,y,w,h), ForeColor = color,
            Font = new Font("Segoe UI", size, bold ? FontStyle.Bold : FontStyle.Regular),
            UseMnemonic = false, TextAlign = ContentAlignment.MiddleLeft };
        Controls.Add(label);
        return label;
    }

    Button ActionButton(string title, int x, int y, int width, bool primary, Action fn) {
        var b = new Button { Text = title, Bounds = new Rectangle(x,y,width,42), FlatStyle = FlatStyle.Flat,
            BackColor = primary ? Rose : Color.FromArgb(40,39,46), ForeColor = primary ? Color.Black : Color.White,
            Font = new Font("Segoe UI",10,FontStyle.Bold), Cursor = Cursors.Hand };
        b.FlatAppearance.BorderSize = 0;
        b.Click += delegate {
            try { fn(); }
            catch (Exception e) { MessageBox.Show(this,e.Message,"FoxEdge",MessageBoxButtons.OK,MessageBoxIcon.Information); }
        };
        Controls.Add(b);
        return b;
    }

    internal Setup() {
        SuspendLayout();
        AutoScaleDimensions = new SizeF(96,96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "FoxEdge Setup";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        ClientSize = new Size(568,585);
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        BackColor = Color.FromArgb(15,14,18);
        using (var stream = new MemoryStream(Resource("edge-128.png")))
        using (var icon = Image.FromStream(stream)) {
            Controls.Add(new PictureBox { Image = new Bitmap(icon), SizeMode = PictureBoxSizeMode.Zoom,
                Bounds = new Rectangle(22,18,74,74) });
        }
        Line("FoxEdge",100,16,300,46,23,Color.White,true);
        Line("New tab  +  YouTube auto-resume",102,60,400,25,10,Muted);
        Line("Finish in Microsoft Edge",28,111,510,34,16,Color.White,true);
        Line("The files are ready. Edge needs your approval to replace New Tab and remember playback on www.youtube.com.",29,151,503,54,10.5f,Muted);
        Line("1    Turn on Developer mode in edge://extensions.",29,217,511,31,11,Color.White);
        Line("2    Click Load unpacked and paste the folder path.",29,250,511,31,11,Color.White);
        Line("3    Choose Select Folder and keep the new tab change.",29,283,527,31,11,Color.White);
        var box = new TextBox { ReadOnly = true, Text = Destination, AccessibleName = "Extension folder",
            Font = new Font("Segoe UI",10), BackColor = BackColor, ForeColor = Muted,
            BorderStyle = BorderStyle.None, Bounds = new Rectangle(33,334,502,24), TabStop = false };
        Controls.Add(box);
        var open = ActionButton("Copy path && open Edge",32,371,240,true,delegate {
            Clipboard.SetText(Destination);
            OpenEdge("edge://extensions/");
        });
        ActionButton("Copy path",284,371,120,false,delegate { Clipboard.SetText(Destination); });
        ActionButton("View files",416,371,120,false,delegate { Process.Start("explorer.exe", "\"" + Destination + "\""); });
        Line("Keep this folder in place. You can close Setup after loading FoxEdge.",29,432,515,34,9.5f,Muted);
        Line("Optional extras",29,479,510,25,11,Color.White,true);
        ActionButton("uBlock Origin Lite",32,516,172,false,delegate {
            OpenEdge("https://microsoftedge.microsoft.com/addons/detail/ublock-origin-lite/cimighlppcgcoapaliogpjjdehbnofhn");
        });
        ActionButton("SponsorBlock",216,516,152,false,delegate {
            OpenEdge("https://microsoftedge.microsoft.com/addons/detail/sponsorblock-for-youtube-/mbmgnelfcpoecdepckhlhegpcehmpmji");
        });
        ActionButton("Edge settings",380,516,156,false,delegate {
            OpenEdge("edge://settings/");
        });
        AcceptButton = open;
        ActiveControl = open;
        ResumeLayout(true);
    }

    [STAThread]
    static int Main(string[] args) {
        try {
            if (args.Length == 2 && args[0] == "--extract") {
                Install(args[1]);
                return 0;
            }
            if (args.Length != 0) return 2;
            Install(Destination);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new Setup());
            return 0;
        } catch (Exception ex) {
            if (args.Length == 0)
                MessageBox.Show(ex.Message, "FoxEdge Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
