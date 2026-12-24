using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

// Only accepts files explicitly chosen in the native picker. No browser profile access.
internal static class ChromeImport {
    internal enum Kind { Passwords, Bookmarks, History }
    [DataContract]
    internal sealed class Item {
        [DataMember] internal Kind Type;
        [DataMember] internal string Url;
        [DataMember] internal string Title;
        [DataMember] internal string User;
        [DataMember] internal string Password;
        [DataMember] internal string Note;
        [DataMember] internal long Micros;
        internal string Key {
            get {
                // A repeated login with a different password is a conflict, never an overwrite.
                return (int)Type + "\n" + Url + "\n" + (Type==Kind.Passwords?User:
                    Type==Kind.History?Micros.ToString():Title);
            }
        }
    }
    internal sealed class Batch {
        internal readonly List<Item> Items = new List<Item>();
        internal int Invalid, Duplicates, Conflicts;
        internal Kind Type;
        int size;
        readonly Dictionary<string,Item> known;
        internal Batch(Kind type, IEnumerable<Item> existing) {
            Type=type;
            known=existing.ToDictionary(i=>i.Key, StringComparer.Ordinal);
        }
        internal void Add(Item i) {
            Uri uri;
            if (String.IsNullOrWhiteSpace(i.Url) || i.Url.Length>8192 || i.Url.Contains("\\") ||
                i.Url.Any(Char.IsControl) || !Uri.TryCreate(i.Url, UriKind.Absolute, out uri) ||
                (uri.Scheme!="http" && uri.Scheme!="https") || String.IsNullOrEmpty(uri.Host) ||
                uri.UserInfo.Length!=0 || (Type==Kind.Passwords && String.IsNullOrEmpty(i.Password))) {
                Invalid++; return;
            }
            i.Type=Type;
            i.Url=Type==Kind.Passwords?uri.GetLeftPart(UriPartial.Authority):uri.AbsoluteUri;
            try{
                string host=uri.IdnHost;
                if(String.IsNullOrWhiteSpace(i.Title)) i.Title=host;
            }catch(UriFormatException){Invalid++;return;}
            Item old;
            if(known.TryGetValue(i.Key,out old)){
                if(old.Password!=i.Password || old.Note!=i.Note) Conflicts++;
                else Duplicates++;
                return;
            }
            size+=i.Url.Length+i.Title.Length+(i.Password??"").Length+(i.Note??"").Length+(i.User??"").Length;
            if(known.Count>=100000 || size>48*MiB) throw new InvalidDataException();
            known.Add(i.Key,i);
            Items.Add(i);
        }
    }
    const int MiB = 1024*1024;
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false,true);
    static byte[] ReadBounded(string path,int max) {
        using(var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
            if(file.Length==0 || file.Length>max)throw new InvalidDataException();
            byte[] bytes=new byte[(int)file.Length];
            for(int pos=0;pos<bytes.Length;){
                int n=file.Read(bytes,pos,bytes.Length-pos);
                if(n==0)throw new EndOfStreamException();
                pos+=n;
            }
            return bytes;
        }
    }
    internal static Batch Parse(string file, IEnumerable<Item> existing) {
        string ext=Path.GetExtension(file).ToLowerInvariant();
        Kind kind;
        switch(ext){
            case ".csv": kind=Kind.Passwords;break;
            case ".htm": case ".html": kind=Kind.Bookmarks;break;
            case ".json": kind=Kind.History;break;
            default: throw new InvalidDataException();
        }
        var batch=new Batch(kind,existing);
        var bytes=ReadBounded(file,kind==Kind.Passwords?16*MiB:64*MiB);
        try {
            int offset=bytes.Length>=3 && bytes[0]==239 && bytes[1]==187 && bytes[2]==191 ? 3:0;
            if(kind==Kind.History){
                using(var stream=new MemoryStream(bytes,offset,bytes.Length-offset,false)){
                    var history=(HistoryFile)Codec(typeof(HistoryFile)).ReadObject(stream);
                    if(history==null || history.Entries==null)throw new InvalidDataException();
                    foreach(var e in history.Entries){
                        if(e==null || e.Time<0 || e.Time>253402300799999999L){batch.Invalid++;continue;}
                        batch.Add(new Item{Url=e.Url, Title=e.Title, Micros=e.Time});
                    }
                }
            } else {
                string input=Utf8.GetString(bytes,offset,bytes.Length-offset);
                if(input.Contains("\0"))throw new InvalidDataException();
                if(kind==Kind.Passwords) Passwords(input,batch);
                else Bookmarks(input,batch);
            }
            return batch;
        } finally { Array.Clear(bytes,0,bytes.Length); }
    }

    [DataContract] sealed class HistoryFile {
        [DataMember(Name="Browser History")] public Visit[] Entries {get;set;}
    }
    [DataContract] sealed class Visit {
        [DataMember(Name="url")] public string Url {get;set;}
        [DataMember(Name="title")] public string Title {get;set;}
        [DataMember(Name="time_usec")] public long Time {get;set;}
    }
    static void Passwords(string input, Batch batch) {
        string[] headers=null;
        int url=-1,user=-1,secret=-1,note=-1,title=-1;
        foreach(var row in Rows(input)){
            if(headers==null){
                headers=row.Select(x=>x.Trim().ToLowerInvariant()).ToArray();
                url=Array.IndexOf(headers,"url"); user=Array.IndexOf(headers,"username");
                secret=Array.IndexOf(headers,"password"); note=Array.IndexOf(headers,"note");
                title=Array.IndexOf(headers,"name");
                if(url<0 || user<0 || secret<0 || headers.Distinct().Count()!=headers.Length)
                    throw new InvalidDataException();
                continue;
            }
            if(row.Length!=headers.Length || row[user].Any(Char.IsControl)){batch.Invalid++;continue;}
            batch.Add(new Item{Url=row[url],User=row[user],Password=row[secret],
                Title=title<0?"":row[title],Note=note<0?"":row[note]});
        }
        if(headers==null)throw new InvalidDataException();
    }
    // Preserve spaces, escaped quotes and line breaks in Chrome's CSV exports.
    static IEnumerable<string[]> Rows(string input) {
        var row=new List<string>();
        var field=new StringBuilder();
        bool quoted=false, closed=false;
        for(int n=0;n<=input.Length;n++){
            char c=n==input.Length?'\n':input[n];
            if(quoted){
                if(c!='"')field.Append(c);
                else if(n+1<input.Length && input[n+1]=='"'){field.Append('"');n++;}
                else {quoted=false;closed=true;}
            } else if(c==',' || c=='\n' || c=='\r'){
                if(row.Count>=64)throw new InvalidDataException();
                row.Add(field.ToString());field.Clear();closed=false;
                if(c!=','){
                    if(row.Count!=1 || row[0].Length>0)yield return row.ToArray();
                    row.Clear();
                    if(c=='\r' && n+1<input.Length && input[n+1]=='\n')n++;
                }
            } else if(closed)throw new InvalidDataException();
            else if(c=='"'){
                if(field.Length!=0)throw new InvalidDataException();
                quoted=true;
            } else field.Append(c);
            if(field.Length>65536)throw new InvalidDataException();
        }
        if(quoted)throw new InvalidDataException();
    }
    static void Bookmarks(string input,Batch batch) {
        // Parse only Chrome's exported anchor and folder lines. Never render imported markup.
        if(input.IndexOf("NETSCAPE-Bookmark-file",StringComparison.OrdinalIgnoreCase)<0)
            throw new InvalidDataException();
        var pattern=new Regex(@"^\s*(?:<DT>\s*)?(?:<A\s+HREF=""([^""]*)""[^>]*>(.*?)</A>|<H3[^>]*>(.*?)</H3>|(</DL>))",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
        var folders=new List<string>();
        using(var reader=new StringReader(input)){
            string line;
            while((line=reader.ReadLine())!=null){
                var m=pattern.Match(line);
                if(!m.Success){
                    if(line.IndexOf("<A ",StringComparison.OrdinalIgnoreCase)>=0)batch.Invalid++;
                    continue;
                }
                if(m.Groups[4].Success){if(folders.Count>0)folders.RemoveAt(folders.Count-1);}
                else if(m.Groups[3].Success){
                    if(folders.Count>=64 || m.Groups[3].Length>1024)throw new InvalidDataException();
                    folders.Add(WebUtility.HtmlDecode(m.Groups[3].Value));
                } else {
                    var label=WebUtility.HtmlDecode(m.Groups[2].Value);
                    if(folders.Count>0)label=String.Join(" / ",folders)+" / "+label;
                    batch.Add(new Item{Url=WebUtility.HtmlDecode(m.Groups[1].Value),Title=label});
                }
            }
        }
    }

    static DataContractJsonSerializer Codec(Type type) {
        return new DataContractJsonSerializer(type,new DataContractJsonSerializerSettings{MaxItemsInObjectGraph=1500000});
    }
    internal static List<Item> Load(string path) {
        if(!File.Exists(path))return new List<Item>();
        byte[] clear=ProtectedData.Unprotect(ReadBounded(path,96*MiB),null,DataProtectionScope.CurrentUser);
        try{
            using(var stream=new MemoryStream(clear,false)){
                var items=(List<Item>)Codec(typeof(List<Item>)).ReadObject(stream);
                if(items==null || items.Count>100000)throw new InvalidDataException();
                return items;
            }
        }finally{Array.Clear(clear,0,clear.Length);}
    }
    internal static void Save(string path, List<Item> items) {
        byte[] encrypted;
        using(var stream=new MemoryStream()){
            try{
                Codec(typeof(List<Item>)).WriteObject(stream,items);
                if(stream.Length>90*MiB)throw new InvalidDataException();
                var bytes=stream.ToArray();
                try{encrypted=ProtectedData.Protect(bytes,null,DataProtectionScope.CurrentUser);}
                finally{Array.Clear(bytes,0,bytes.Length);}
            }finally{Array.Clear(stream.GetBuffer(),0,(int)stream.Length);}
        }
        string tmp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        try{
            using(var f=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                f.Write(encrypted,0,encrypted.Length);f.Flush(true);
            }
            if(File.Exists(path))File.Replace(tmp,path,null);
            else File.Move(tmp,path);
        }finally{if(File.Exists(tmp))File.Delete(tmp);}
    }
}
