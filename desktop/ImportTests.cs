using System;
using System.IO;
using System.Collections.Generic;
using System.Text;
using System.Linq;
using System.Security.Cryptography;

internal sealed partial class Browser {
    static void Require(bool ok,string reason){if(!ok)throw new Exception(reason);}
    static void TestImports(string root){
        string vault=Path.Combine(root,"test.dpapi");
        var items=ChromeImport.Load(vault);
        if(log.EndsWith("reopen.txt")){
            Require(items.Count==3 && items[0].Password==" test, \"value\" " && items[2].Micros==1700000000000000L,"Vault restart");
            Note("Encrypted Chrome imports survived restart");
            return;
        }
        string csv=Path.Combine(root,"fixture.csv");
        string html=Path.Combine(root,"fixture.html");
        string json=Path.Combine(root,"fixture.json");
        File.WriteAllText(csv,"name,url,username,password,note\r\n"+
            "Demo,https://demo.example/login,alice@example.test,\" test, \"\"value\"\" \",\"two\r\nlines\"\r\n"+
            "Demo,https://demo.example/,alice@example.test,other,\r\n"+
            "Demo,javascript:alert(1),test,invalid,\r\n"+
            "Demo,https://user:pass@demo.example,test,invalid,\r\n",Encoding.UTF8);
        var logins=ChromeImport.Parse(csv,items);
        Require(logins.Items.Count==1 && logins.Invalid==2 && logins.Conflicts==1,"CSV validation");
        var entry=logins.Items.Single();
        Require(entry.Note=="two\r\nlines" && entry.Password==" test, \"value\" " && entry.Url=="https://demo.example","CSV fidelity");
        var package=LoginClipboard.Package(entry.Password);
        Require(package.GetDataPresent("ExcludeClipboardContentFromMonitorProcessing",false) &&
            (string)package.GetData(System.Windows.Forms.DataFormats.UnicodeText,false)==entry.Password,"Clipboard package");
        // Only exercise the system clipboard on the disposable hosted Windows runner.
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")=="true" &&
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")=="github-hosted"){
            Require(LoginClipboard.Copy(entry.Password),"Copy sample");
            Require(System.Windows.Forms.Clipboard.ContainsData("ExcludeClipboardContentFromMonitorProcessing"),"Clipboard history opt-out");
            LoginClipboard.Expire();
            Require(!System.Windows.Forms.Clipboard.ContainsText(),"Timed clear");
            Require(LoginClipboard.Copy(entry.Password),"Copy sample again");
            System.Windows.Forms.Clipboard.SetText("later copy");
            LoginClipboard.Expire();
            Require(System.Windows.Forms.Clipboard.GetText()=="later copy","Keep newer copy");
            Note("Clipboard exclusions, expiry and replacement passed");
        }
        items.Add(entry);
        Require(ChromeImport.Parse(csv,items).Duplicates==1,"Duplicate account");
        File.WriteAllText(csv,"url,username,password\nhttps://example.org,test,\"broken");
        try{ChromeImport.Parse(csv,items);throw new Exception("Broken quote accepted");}
        catch(InvalidDataException){}
        File.WriteAllText(html,"<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<DT><H3>Work</H3>\n<DL><p>\n"+
            "<DT><A HREF=\"https://example.org/?a=1&amp;b=2\" ADD_DATE=\"1\">Fish &amp; chips</A>\n"+
            "<DT><A HREF=\"file:///tmp/test\">No</A>\n</DL><p>");
        var links=ChromeImport.Parse(html,items);
        Require(links.Invalid==1 && links.Items.Single().Title=="Work / Fish & chips" &&
            links.Items[0].Url.EndsWith("?a=1&b=2"),"Bookmark HTML");
        items.AddRange(links.Items);
        ChromeImport.Save(vault,items);
        File.WriteAllText(json,"{\"Browser History\":[{\"url\":\"https://example.org/\",\"title\":\"News\",\"time_usec\":1700000000000000},{\"url\":\"data:text/html,test\"}]}");
        var visits=ChromeImport.Parse(json,items);
        Require(visits.Items.Count==1 && visits.Invalid==1,"Takeout history");
        items.AddRange(visits.Items);
        ChromeImport.Save(vault,items);
        Require(ChromeImport.Load(vault).Count==3,"Vault update");
        var bytes=File.ReadAllBytes(vault);
        Require(!Encoding.UTF8.GetString(bytes).Contains("alice@example.test"),"Plaintext written");
        bytes[bytes.Length/2]^=1;
        File.WriteAllBytes(vault+".corrupt",bytes);
        try{ChromeImport.Load(vault+".corrupt");throw new Exception("Corrupt vault accepted");}
        catch(CryptographicException){}
        using(var dialog=new ImportWindow(vault,items)){
            foreach(ChromeImport.Kind k in Enum.GetValues(typeof(ChromeImport.Kind))){
                dialog.Switch(k);Require(dialog.VisibleRows==1,"Importer tab "+k);
            }
        }
        Note("Chrome CSV, bookmarks, history, duplicate handling, DPAPI and native dialog passed");
    }
}
