using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

// Native-only settings. The check accepts four flags, never page content or profile data.
internal sealed class PrivacySettings : Form {
    internal struct Flags {
        internal bool Strict, Reputation, Autosave, Autofill;
        static string State(bool enabled) { return enabled ? "On" : "Off"; }
        internal string Report() {
            return String.Join(Environment.NewLine,new[]{
                "FoxEdge | Boss AI Check",
                "Strict tracking prevention: "+State(Strict),
                "Site reputation checks required: "+State(Reputation),
                "Password autosave: "+State(Autosave),
                "Form autofill: "+State(Autofill)
            });
        }
    }
    readonly CheckBox choice=new CheckBox();
    readonly TextBox preview=new TextBox();
    readonly Label status=new Label();
    readonly Button run,copy,update;
    readonly string marker;
    readonly Func<Flags> read;
    bool saving;
    internal bool OptIn {get{return choice.Checked;} set{choice.Checked=value;}}
    internal bool CanCopy {get{return copy.Enabled;}}
    internal string Results {get{return preview.Text;}}

    internal PrivacySettings(string profile,Func<Flags> inspect) {
        marker=Path.Combine(profile,"boss-ai-check.enabled");
        read=inspect;
        Text="FoxEdge   /   Settings";
        StartPosition=FormStartPosition.CenterParent;
        FormBorderStyle=FormBorderStyle.FixedDialog;
        MaximizeBox=false; MinimizeBox=false; ShowInTaskbar=false;
        Font=new Font("Segoe UI",10);
        AutoScaleDimensions=new SizeF(96,96); AutoScaleMode=AutoScaleMode.Dpi;
        ClientSize=new Size(548,506);
        BackColor=Color.FromArgb(20,19,24); ForeColor=Color.White;
        var muted=Color.FromArgb(201,198,212);
        choice.Text="Boss AI Check";
        choice.Font=new Font("Segoe UI",15,FontStyle.Bold);
        choice.Checked=File.Exists(marker);
        Place(choice,24,15,490,42);
        Place(new Label{Text="Check four FoxEdge settings on demand. This runs locally without an AI service, a PC scan or automatic sharing.",ForeColor=muted},24,64,500,52);
        run=Make("Run Privacy Check",RunCheck,true);
        Place(run,24,121,186,38);
        preview.ReadOnly=true; preview.Multiline=true; preview.BorderStyle=BorderStyle.FixedSingle;
        preview.BackColor=Color.FromArgb(36,34,43); preview.ForeColor=Color.White;
        preview.ScrollBars=ScrollBars.Vertical;
        Place(preview,24,174,500,122);
        Place(new Label{Text="Sites can see the public IP of your connection. FoxEdge does not mask it. This check cannot verify a VPN or tell what a site logged.",ForeColor=muted},24,307,500,52);
        status.ForeColor=muted;
        Place(status,24,362,500,28);
        copy=Make("Copy results",CopyResults,false);
        Place(copy,24,396,146,36);
        var tor=Make("New Tor window",delegate{DialogResult=DialogResult.Retry;Close();},false);
        tor.ForeColor=Color.FromArgb(220,193,255);
        tor.AccessibleDescription="Open the Tor Browser component (Ctrl+Shift+P)";
        Place(tor,184,396,195,36);
        var close=Make("Close",Close,false);
        Place(close,416,450,108,36);
        update=Make("Updates",delegate{DialogResult=DialogResult.Yes;Close();},false);
        Place(update,391,396,133,36);
        Place(new Label{Text="FoxEdge  "+Updates.Current,ForeColor=muted},24,458,330,28);
        CancelButton=close;
        ResetPreview();
        choice.CheckedChanged+=delegate {SaveChoice();};
    }
    internal void ShowUpdateNotice(){update.Text="Update ready";update.ForeColor=Color.FromArgb(255,172,114);}
    void Place(Control c,int x,int y,int w,int h) {
        c.SetBounds(x,y,w,h); Controls.Add(c);
    }
    Button Make(string label,Action action,bool primary) {
        var b=new Button{Text=label,FlatStyle=FlatStyle.Flat,
            BackColor=primary?Color.FromArgb(255,163,108):Color.FromArgb(52,49,62),
            ForeColor=primary?Color.Black:Color.White};
        b.FlatAppearance.BorderSize=0;
        b.Click+=delegate {action();};
        return b;
    }
    void ResetPreview() {
        preview.Clear(); copy.Enabled=false; run.Enabled=OptIn;
        status.Text=OptIn?"Nothing is shared automatically.":"Turn on Boss AI Check to run it.";
    }
    void SaveChoice() {
        if(saving)return;
        saving=true;
        try {
            if(OptIn) {
                using(File.Open(marker,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {}
            } else File.Delete(marker);
            ResetPreview();
        } catch(Exception) {
            choice.Checked=File.Exists(marker);
            ResetPreview();
            status.Text="Could not save this preference. Check folder permissions.";
        } finally {saving=false;}
    }
    internal void RunCheck() {
        ResetPreview();
        if(!OptIn || !File.Exists(marker))return;
        try {
            preview.Text=read().Report();
            copy.Enabled=true;
            status.Text="Review before copying. You choose where to paste it.";
        } catch(Exception) {status.Text="Settings unavailable. Reopen Settings and try again.";}
    }
    void CopyResults() {
        if(!OptIn || !CanCopy || Results.Length==0)return;
        try {
            Clipboard.SetText(Results);
            status.Text="Copied to the clipboard. Paste it yourself to share.";
        } catch(Exception) {status.Text="Clipboard busy. Select the text above to copy it manually.";}
    }
}
