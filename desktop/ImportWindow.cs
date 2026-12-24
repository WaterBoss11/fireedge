using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using Item = ChromeImport.Item;
using Kind = ChromeImport.Kind;

internal sealed class ImportWindow : Form {
    readonly Color panel=Color.FromArgb(37,35,44), muted=Color.FromArgb(194,190,205);
    readonly Color accent=Color.FromArgb(255,163,108);
    readonly string path;
    readonly TextBox search=new TextBox();
    readonly ListView list=new ListView();
    readonly Button[] tabs=new Button[3];
    readonly Label status=new Label(), help=new Label();
    readonly Button open, remove, view;
    readonly List<Item> all;
    Kind current;
    internal string Destination;

    internal ImportWindow(string file, List<Item> data) {
        path=file; all=data;
        Text="FoxEdge   /   Saved items";
        StartPosition=FormStartPosition.CenterParent;
        BackColor=Color.FromArgb(20,19,24); ForeColor=Color.White;
        Font=new Font("Segoe UI",10); AutoScaleDimensions=new SizeF(96,96);
        AutoScaleMode=AutoScaleMode.Dpi; KeyPreview=true;
        ClientSize=new Size(800,574); MinimumSize=new Size(755,570);
        MaximizeBox=false; MinimizeBox=false; FormBorderStyle=FormBorderStyle.FixedDialog;
        ShowInTaskbar=false;
        var title=new Label{Text="Saved items",Font=new Font("Segoe UI",18,FontStyle.Bold)};
        Place(title,24,16,440,42);
        Place(Make("Choose file...",Pick,true),607,19,169,37);
        var hint=new Label{Text="Choose a browser export. FoxEdge encrypts your saved items for this Windows account.",ForeColor=muted};
        Place(hint,26,65,750,28);
        for(int i=0;i<3;i++){
            Kind k=(Kind)i;
            tabs[i]=Make(k.ToString(),()=>Switch(k),false);
            Place(tabs[i],26+i*140,104,134,36);
        }
        Place(new Label{Text="Search",ForeColor=muted},464,111,60,26);
        search.BackColor=panel;search.ForeColor=Color.White;search.BorderStyle=BorderStyle.FixedSingle;
        search.TextChanged+=delegate{RefreshList();};
        Place(search,525,109,249,30);
        help.ForeColor=muted;Place(help,26,155,750,51);
        list.View=View.Details;list.MultiSelect=false;list.FullRowSelect=true;
        list.HideSelection=false;list.BackColor=panel;list.ForeColor=Color.White;
        list.BorderStyle=BorderStyle.None;list.HeaderStyle=ColumnHeaderStyle.Nonclickable;
        list.SelectedIndexChanged+=delegate{Buttons();};
        list.DoubleClick+=delegate{if(current==Kind.Passwords)ShowLogin();else Visit();};
        Place(list,26,212,748,248);
        status.ForeColor=muted;Place(status,26,470,748,36);
        open=Make("Open site",Visit,false);
        view=Make("View login",ShowLogin,true);
        remove=Make("Remove",RemoveItem,false);
        Place(remove,26,515,114,36);
        Place(open,485,515,135,36);
        Place(view,630,515,144,36);
        KeyDown+=(s,e)=>{if(e.KeyCode==Keys.Escape)Close();};
        Switch(Kind.Passwords);
    }
    void Place(Control c,int x,int y,int w,int h){c.SetBounds(x,y,w,h);Controls.Add(c);}
    Button Make(string label,Action click,bool primary) {
        var b=new Button{Text=label,FlatStyle=FlatStyle.Flat,Cursor=Cursors.Hand,
            BackColor=primary?accent:panel,ForeColor=primary?Color.Black:Color.White};
        b.FlatAppearance.BorderSize=0;b.Click+=delegate{click();};
        return b;
    }
    internal void Switch(Kind k) {
        current=k;
        for(int i=0;i<tabs.Length;i++){
            tabs[i].ForeColor=i==(int)k?accent:Color.White;
            tabs[i].BackColor=i==(int)k?Color.FromArgb(68,43,40):panel;
        }
        help.Text=k==Kind.Passwords?
            "Google Password Manager  >  Settings  >  Export passwords (.csv). Use a private local folder."+
            "\nThe CSV is readable by anyone with access. Delete it after verifying the import.":
            k==Kind.Bookmarks?
            "In Chrome, open Bookmark Manager (Ctrl+Shift+O), then its menu > Export bookmarks (.html).\nFolder names stay with your bookmarks. Select one below to open it.":
            "In Google Takeout, export Chrome history and extract the archive. Choose History.json or BrowserHistory.json.\nOnly web visits are imported. Cookies and signed-in sessions stay in Chrome.";
        list.Columns.Clear();
        list.Columns.Add(k==Kind.Passwords?"Website":"Title",k==Kind.History?265:380);
        list.Columns.Add(k==Kind.Passwords?"Username or email":"Address",k==Kind.History?275:338);
        if(k==Kind.History)list.Columns.Add("Visited",178);
        search.Clear(); RefreshList();
    }
    static string Display(string s){
        if(String.IsNullOrEmpty(s))return "";
        return new string(s.Take(512).Where(c=>!Char.IsControl(c) &&
            Char.GetUnicodeCategory(c)!=System.Globalization.UnicodeCategory.Format).ToArray());
    }
    static string SiteLabel(Item item) {
        var u=new Uri(item.Url);
        return u.Scheme+"://"+u.IdnHost+(u.IsDefaultPort?"":":"+u.Port);
    }
    internal int VisibleRows {get{return list.Items.Count;}}
    void RefreshList(){
        string query=search.Text.Trim();
        list.BeginUpdate();
        try {
            list.Items.Clear();
            var matches=all.Where(i=>i.Type==current && (query.Length==0 ||
                i.Url.IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0 ||
                (i.User??"").IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0 ||
                (i.Title??"").IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0));
            if(current==Kind.History)matches=matches.OrderByDescending(i=>i.Micros);
            int count=0;
            foreach(var i in matches){
                if(++count>1000)continue;
                var row=new ListViewItem(current==Kind.Passwords?SiteLabel(i):Display(i.Title)){Tag=i};
                row.SubItems.Add(Display(current==Kind.Passwords?i.User:i.Url));
                if(current==Kind.History)row.SubItems.Add(i.Micros==0?"":DateTimeOffset.FromUnixTimeMilliseconds(i.Micros/1000).LocalDateTime.ToString("g"));
                list.Items.Add(row);
            }
            status.Text=count>1000?"Showing 1,000 of "+count.ToString("N0")+" matches. Narrow your search.":
                count==0?(query.Length==0?"No items yet. Choose a file to get started.":"No matches."):
                count.ToString("N0")+(count==1?" saved item":" saved items");
        } finally {list.EndUpdate();}
        Buttons();
    }
    Item Selected {get{return list.SelectedItems.Count==0?null:(Item)list.SelectedItems[0].Tag;}}
    void Buttons(){
        if(open==null)return;
        open.Enabled=remove.Enabled=Selected!=null;
        view.Visible=current==Kind.Passwords;
        view.Enabled=Selected!=null;
        open.Left=current==Kind.Passwords?view.Left-open.Width-10:view.Right-open.Width;
    }
    void Visit(){
        if(Selected==null)return;
        Destination=Selected.Url;DialogResult=DialogResult.OK;
    }
    void ShowLogin(){
        var i=Selected;
        if(i==null || i.Type!=Kind.Passwords)return;
        using(var box=new Form{Text="FoxEdge   /   Login",StartPosition=FormStartPosition.CenterParent,
            ClientSize=new Size(570,286),FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false,
            MinimizeBox=false,Font=Font,BackColor=BackColor,ForeColor=ForeColor,ShowInTaskbar=false})
        using(var timer=new Timer{Interval=20000}){
            var site=new TextBox{Text=SiteLabel(i),ReadOnly=true,BackColor=panel,ForeColor=accent,BorderStyle=BorderStyle.None};
            var account=new TextBox{Text=i.User,ReadOnly=true,BackColor=panel,ForeColor=Color.White};
            var secret=new TextBox{ReadOnly=true,BackColor=panel,ForeColor=Color.White,ShortcutsEnabled=false,Text="••••••••"};
            var notes=new TextBox{ReadOnly=true,BackColor=panel,ForeColor=muted,Multiline=true,ScrollBars=ScrollBars.Vertical,ShortcutsEnabled=false};
            var reveal=Make("Show for 20 seconds",()=>{secret.Text=i.Password;notes.Text=i.Note;timer.Stop();timer.Start();},true);
            var done=Make("Done",box.Close,false);
            var warning=new Label{Text="Copy closes this window. Other apps may read the clipboard.",ForeColor=muted};
            var copy=Make("Copy for 20 seconds",()=>{
                if(!LoginClipboard.Copy(i.Password)){
                    MessageBox.Show(box,"Clipboard unavailable. Please try again.","FoxEdge");
                    return;
                }
                box.DialogResult=DialogResult.OK;
            },false);
            site.SetBounds(20,18,530,26);account.SetBounds(20,50,530,28);secret.SetBounds(20,85,530,28);
            notes.SetBounds(20,119,530,64);warning.SetBounds(20,192,530,32);
            reveal.SetBounds(20,232,204,36);done.SetBounds(443,232,107,36);
            copy.SetBounds(232,232,200,36);
            box.Controls.AddRange(new Control[]{site,account,secret,notes,warning,reveal,copy,done});
            box.CancelButton=done;
            Action hide=()=>{timer.Stop();secret.Text="••••••••";notes.Clear();};
            box.Deactivate+=delegate{hide();};timer.Tick+=delegate{hide();};
            if(box.ShowDialog(this)==DialogResult.OK)DialogResult=DialogResult.Cancel;
        }
    }
    void RemoveItem(){
        var i=Selected;
        if(i==null || MessageBox.Show(this,"Remove this item from FoxEdge? The source file stays unchanged.",
            "Remove imported item",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
        var next=new List<Item>(all);next.Remove(i);
        if(Commit(next))RefreshList();
    }
    bool Commit(List<Item> next){
        try{ChromeImport.Save(path,next);}
        catch(Exception){MessageBox.Show(this,"Could not save the encrypted library. Check free space and folder access.","FoxEdge");return false;}
        all.Clear();all.AddRange(next);return true;
    }
    void Pick(){
        using(var choose=new OpenFileDialog{
            Title="Choose a browser export",Multiselect=false,RestoreDirectory=true,
            Filter="Browser exports|*.csv;*.html;*.htm;*.json|Passwords|*.csv|Bookmarks|*.html;*.htm|History|*.json"}){
            if(choose.ShowDialog(this)!=DialogResult.OK)return;
            ChromeImport.Batch batch;
            try{
                UseWaitCursor=true;
                batch=ChromeImport.Parse(choose.FileName,all);
            }catch(Exception){
                MessageBox.Show(this,"Could not read that export. Choose an original UTF-8 CSV, bookmark HTML or Takeout history JSON. Limits are 16 MB per CSV, 64 MB per other file and 100,000 saved items.","Saved items");
                return;
            }finally{UseWaitCursor=false;}
            int n=batch.Items.Count;
            string summary=batch.Type+" to add   "+n.ToString("N0")+"\nDuplicates   "+batch.Duplicates+
                "\nConflicts kept unchanged   "+batch.Conflicts+"\nUnsupported rows   "+batch.Invalid;
            if(n==0){MessageBox.Show(this,summary+"\n\nNothing added.","Saved items");return;}
            if(MessageBox.Show(this,summary+"\n\nSave these items encrypted for your Windows account? Anyone using this unlocked account can view them in FoxEdge.",
                "Saved items",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            if(!Commit(all.Concat(batch.Items).ToList()))return;
            Switch(batch.Type);
            if(batch.Type==Kind.Passwords)MessageBox.Show(this,"Check your saved logins, then delete the unencrypted CSV and its copy in the Recycle Bin. FoxEdge never removes your original file.","Import complete");
        }
    }
}

// Invoked only by the explicit Copy password button. Never read clipboard contents.
internal static class LoginClipboard {
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern uint GetClipboardSequenceNumber();
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern bool OpenClipboard(IntPtr owner);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern bool EmptyClipboard();
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern bool CloseClipboard();

    const string Exclude="ExcludeClipboardContentFromMonitorProcessing";
    static readonly Timer expiry=new Timer();
    static uint sequence;
    // Labs uses a short-lived helper. The stable browser keeps its message loop.
    static readonly System.Diagnostics.Stopwatch lifetime=new System.Diagnostics.Stopwatch();
    internal static bool Standalone {get;set;}
    internal static bool Pending {get{return sequence!=0;}}
    static int attempts;
    static LoginClipboard(){
        expiry.Tick+=delegate{Expire();};
        Application.ApplicationExit+=delegate{if(!Standalone)Expire();};
    }
    internal static DataObject Package(string password){
        var data=new DataObject();
        data.SetData(Exclude,false,new MemoryStream(new byte[4]));
        data.SetData(DataFormats.UnicodeText,false,password);
        return data;
    }
    internal static bool Copy(string password){
        try {
            Clipboard.SetDataObject(Package(password),true,4,40);
            sequence=GetClipboardSequenceNumber();
            expiry.Stop();attempts=0;
            lifetime.Restart();
            if(sequence==0)return false;
            if(!Standalone){expiry.Interval=20000;expiry.Start();}
            return true;
        } catch(System.Runtime.InteropServices.ExternalException){return false;}
    }
    // Run after releasing the vault lock and disposing the native form. No password
    // is passed back to Electron. A later clipboard change ends the wait early.
    internal static void FinishStandalone(){
        if(!Standalone || !Pending)return;
        while(lifetime.ElapsedMilliseconds<20000){
            if(GetClipboardSequenceNumber()!=sequence){sequence=0;return;}
            System.Threading.Thread.Sleep(100);
        }
        for(int i=0;i<12 && !TryExpire();i++)System.Threading.Thread.Sleep(500);
    }
    internal static void Expire(){
        expiry.Stop();
        if(!TryExpire() && ++attempts<12){expiry.Interval=500;expiry.Start();}
    }
    static bool TryExpire(){
        if(sequence==0)return true;
        if(OpenClipboard(IntPtr.Zero)){
            try{
                // Test under the same clipboard lock, so a later copy stays intact.
                if(GetClipboardSequenceNumber()!=sequence || EmptyClipboard()){sequence=0;return true;}
            }finally{CloseClipboard();}
        }
        return false;
    }
}
