// Only compiled into the disposable Windows UI test copy. No personal profiles.
using System;
using System.IO;
using System.Linq;
using System.Windows.Forms;

internal static class PasswordFixture {
    internal static void Drive(ImportWindow owner) {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" ||
           Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")
            throw new InvalidOperationException();
        var csv=File.ReadAllLines(Path.Combine(Environment.GetEnvironmentVariable("LABS_FIXTURES"),"sample.csv"));
        string sample=csv[1].Split(',')[2];
        if(!sample.StartsWith("private-demo-"))throw new InvalidOperationException();
        owner.Shown+=delegate{
            owner.BeginInvoke(new Action(delegate{
                var list=owner.Controls.OfType<ListView>().Single();
                if(list.Items.Count!=1)Environment.Exit(31);
                list.Focus();
                list.Items[0].Selected=true;
                var tick=new Timer{Interval=125};
                bool testDisplay=Environment.GetEnvironmentVariable("LABS_TEST_DISPLAY")=="1";
                var elapsed=new System.Diagnostics.Stopwatch();
                Form other=null;
                bool deactivated=false;
                long copyStarted=0;
                // Close a revealed login without copying, then reopen it in
                // the same library process. Repeat after a process restart.
                const string sentinel="unchanged fixture clipboard";
                Clipboard.SetText(sentinel);
                int stage=-2;
                tick.Tick+=delegate{
                    var dialog=Application.OpenForms.Cast<Form>().FirstOrDefault(f=>f.Text=="FoxEdge   /   Login");
                    if(dialog==null)return;
                    if(LoginClipboard.Pending)Environment.Exit(40);
                    var boxes=dialog.Controls.OfType<TextBox>().ToArray();
                    bool visible=boxes.Any(b=>b.Text==sample);
                    bool masked=!visible && boxes.Any(b=>b.Text=="••••••••");
                    var show=dialog.Controls.OfType<Button>().Single(b=>b.Text.StartsWith("Show for"));
                    if(stage==-2){
                        if(!masked)Environment.Exit(41);
                        stage=-1;
                        show.PerformClick();
                    }else if(stage==-1){
                        if(!visible)Environment.Exit(42);
                        tick.Stop();
                        stage=0;
                        dialog.Controls.OfType<Button>().Single(b=>b.Text=="Done").PerformClick();
                    }else if(stage==0){
                        if(!masked)Environment.Exit(32);
                        if(Clipboard.GetText()!=sentinel)Environment.Exit(43);
                        Console.WriteLine("reopened-masked");
                        stage=testDisplay?1:5;
                        dialog.Deactivate+=delegate{deactivated=true;};
                        elapsed.Restart();
                        show.PerformClick();
                    }else if(stage==1){
                        // Observe the real reveal timer, independently of the copy timer.
                        if(deactivated || elapsed.ElapsedMilliseconds>22000)Environment.Exit(34);
                        if(visible)return;
                        if(!masked || elapsed.ElapsedMilliseconds<19800)Environment.Exit(35);
                        Console.WriteLine("timer-masked");
                        stage=2;
                        show.PerformClick();
                    }else if(stage==2){
                        if(!visible || deactivated)Environment.Exit(36);
                        stage=3;
                        elapsed.Restart();
                        other=new Form{Text="Fixture window"};
                        other.Show();
                        other.Activate();
                    }else if(stage==3){
                        if(elapsed.ElapsedMilliseconds>2000)Environment.Exit(37);
                        if(!deactivated)return;
                        if(!masked || Form.ActiveForm!=other)Environment.Exit(38);
                        stage=4;
                        other.Close();
                        other.Dispose();
                        dialog.Activate();
                    }else if(stage==4){
                        if(!masked || Form.ActiveForm!=dialog)Environment.Exit(39);
                        Console.WriteLine("switch-masked");
                        stage=5;
                        show.PerformClick();
                    }else{
                        tick.Stop();
                        if(!visible)Environment.Exit(33);
                        if(Clipboard.GetText()!=sentinel)Environment.Exit(44);
                        copyStarted=System.Diagnostics.Stopwatch.GetTimestamp();
                        dialog.Controls.OfType<Button>().Single(b=>b.Text.StartsWith("Copy for")).PerformClick();
                    }
                };
                var view=owner.Controls.OfType<Button>().Single(b=>b.Text=="View login");
                tick.Start();
                view.PerformClick();
                if(stage!=0 || LoginClipboard.Pending || Clipboard.GetText()!=sentinel)Environment.Exit(45);
                tick.Start();
                view.PerformClick();
                tick.Dispose();
                if(copyStarted==0 || !LoginClipboard.Pending)Environment.Exit(46);
                Console.WriteLine("copy-start "+copyStarted);
            }));
        };
    }
}
