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
                int stage=0;
                tick.Tick+=delegate{
                    var dialog=Application.OpenForms.Cast<Form>().FirstOrDefault(f=>f.Text=="FoxEdge   /   Login");
                    if(dialog==null)return;
                    var boxes=dialog.Controls.OfType<TextBox>().ToArray();
                    if(stage==0){
                        if(boxes.Any(b=>b.Text==sample)||!boxes.Any(b=>b.Text=="••••••••"))Environment.Exit(32);
                        stage=1;
                        dialog.Controls.OfType<Button>().Single(b=>b.Text.StartsWith("Show for")).PerformClick();
                    }else{
                        tick.Stop();
                        if(!boxes.Any(b=>b.Text==sample))Environment.Exit(33);
                        dialog.Controls.OfType<Button>().Single(b=>b.Text.StartsWith("Copy for")).PerformClick();
                    }
                };
                tick.Start();
                owner.Controls.OfType<Button>().Single(b=>b.Text=="View login").PerformClick();
                tick.Dispose();
            }));
        };
    }
}
