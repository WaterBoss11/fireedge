using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

// Only reached after the user clicks Update & restart in the native settings dialog.
// Neither an update check nor a web page can install or supply a command.
internal sealed class UpdatePackage : IDisposable {
    const int Limit=64*1024*1024;
    readonly Updates.Release release;
    readonly string folder;
    internal readonly string FileName;
    bool started;

    internal UpdatePackage(Updates.Release item,Version installed,string root){
        if(item==null || item.Number<=installed)throw new InvalidDataException("A newer version is required.");
        release=item;
        folder=Path.Combine(root,Guid.NewGuid().ToString("N"));
        FileName=Path.Combine(folder,"FoxEdge-Setup.exe");
    }
    internal static bool AllowedRedirect(Uri url){
        return url!=null && url.IsAbsoluteUri && url.Scheme==Uri.UriSchemeHttps && url.IsDefaultPort &&
            url.UserInfo.Length==0 && url.Fragment.Length==0 &&
            url.Host=="release-assets.githubusercontent.com" &&
            url.AbsolutePath.StartsWith("/github-production-release-asset/",StringComparison.Ordinal);
    }
    internal async Task Download(CancellationToken cancel){
        using(var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false})){
            http.DefaultRequestHeaders.UserAgent.ParseAdd("FoxEdge-Update");
            http.Timeout=TimeSpan.FromSeconds(50);
            Uri endpoint=new Uri(release.Url);
            for(int hop=0;hop<2;hop++){
                using(var response=await http.GetAsync(endpoint,HttpCompletionOption.ResponseHeadersRead,cancel)){
                    int code=(int)response.StatusCode;
                    if(hop==0 && (code==302 || code==303 || code==307 || code==308) && AllowedRedirect(response.Headers.Location)){
                        endpoint=response.Headers.Location;
                        continue;
                    }
                    if(code!=200 || response.Content.Headers.ContentLength>Limit)throw new InvalidDataException("Unexpected download response.");
                    using(var source=await response.Content.ReadAsStreamAsync())await Stage(source,cancel);
                    return;
                }
            }
            throw new InvalidDataException("Unexpected redirect.");
        }
    }
    internal async Task Stage(Stream source,CancellationToken cancel){
        cancel.ThrowIfCancellationRequested();
        Directory.CreateDirectory(folder);
        if((File.GetAttributes(folder)&FileAttributes.ReparsePoint)!=0)throw new IOException("Linked staging folder.");
        using(var output=new FileStream(FileName,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,true)){
            byte[] bytes=new byte[65536];
            int n;
            while((n=await source.ReadAsync(bytes,0,bytes.Length,cancel))>0){
                if(output.Length+n>Limit)throw new InvalidDataException("Update too large.");
                await output.WriteAsync(bytes,0,n,cancel);
            }
        }
        cancel.ThrowIfCancellationRequested();
        using(OpenChecked()){}
    }
    internal FileStream OpenChecked(){
        if((File.GetAttributes(FileName)&FileAttributes.ReparsePoint)!=0)throw new IOException("Linked package.");
        var stream=File.Open(FileName,FileMode.Open,FileAccess.Read,FileShare.Read);
        try{
            if(stream.Length==0 || stream.Length>Limit || !release.Matches(stream))
                throw new InvalidDataException("Update checksum mismatch.");
            var info=FileVersionInfo.GetVersionInfo(FileName);
            if(info.ProductName!="FoxEdge" || info.FileDescription!="FoxEdge for Windows" ||
               info.FileVersion!=release.Number.ToString(3)+".0")
                throw new InvalidDataException("Unexpected product or version.");
            return stream;
        }catch{stream.Dispose();throw;}
    }
    // Windows Attachment Services records the internet source and applies local
    // security policy. Refusal or a missing service aborts the update.
    [ComImport,InterfaceType(ComInterfaceType.InterfaceIsIUnknown),Guid("73DB1241-1E85-4581-8E4F-A81E1D0F8C57")]
    interface IAttachmentExecute {
        void SetClientTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
        void SetClientGuid(ref Guid guid);
        void SetLocalPath([MarshalAs(UnmanagedType.LPWStr)] string path);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
        void SetSource([MarshalAs(UnmanagedType.LPWStr)] string source);
        void SetReferrer([MarshalAs(UnmanagedType.LPWStr)] string referer);
        void CheckPolicy();
        void Prompt(IntPtr owner,int prompt,out int action);
        void Save();
    }
    internal void ApplyWindowsPolicy(){
        var type=Type.GetTypeFromCLSID(new Guid("4125DD96-E03A-4103-8F70-E0597D803B9C"),true);
        var attachment=(IAttachmentExecute)Activator.CreateInstance(type);
        try{
            attachment.SetClientTitle("FoxEdge");
            attachment.SetLocalPath(FileName);
            attachment.SetSource(release.Url);
            attachment.Save();
        }finally{Marshal.FinalReleaseComObject(attachment);}
    }
    internal void StartInstaller(){
        if(started || release.Number<=Updates.Current)throw new InvalidOperationException();
        ApplyWindowsPolicy();
        // Recheck after scanning, and prevent replacement through launch.
        using(OpenChecked())
        using(var setup=Process.Start(new ProcessStartInfo(FileName,"--update"){
            UseShellExecute=true,WorkingDirectory=folder,Verb="open"
        })){
            if(setup==null)throw new IOException("Setup did not start.");
            started=true;
        }
    }
    public void Dispose(){
        if(started)return;
        Remove(folder);
    }
    static void Remove(string dir){
        try{
            if(!Directory.Exists(dir) || (File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)return;
            File.Delete(Path.Combine(dir,"FoxEdge-Setup.exe"));
            Directory.Delete(dir,false);
        }catch(IOException){}catch(UnauthorizedAccessException){}
    }
    internal static void CleanOld(string root){
        try{
            if(!Directory.Exists(root) || (File.GetAttributes(root)&FileAttributes.ReparsePoint)!=0)return;
            foreach(string dir in Directory.GetDirectories(root)){
                Guid key;
                if(Guid.TryParseExact(Path.GetFileName(dir),"N",out key) &&
                    Directory.GetLastWriteTimeUtc(dir)<DateTime.UtcNow.AddDays(-1))Remove(dir);
            }
        }catch(IOException){}catch(UnauthorizedAccessException){}
    }
}
