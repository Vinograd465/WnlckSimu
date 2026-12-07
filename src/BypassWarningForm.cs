namespace Winlocker;

internal sealed class BypassWarningForm : Form
{
    private readonly System.Windows.Forms.Timer _autoClose;

    public BypassWarningForm()
    {
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.CenterScreen;
        Size = new Size(280, 130);
        BackColor = Color.FromArgb(120, 0, 0);
        TopMost = true;
        ShowInTaskbar = false;
        KeyPreview = true;

        var lbl = new Label
        {
            Text = "ОБНАРУЖЕНА ПОПЫТКА ОБХОДА СИСТЕМЫ!",
            ForeColor = Color.White,
            Font = new Font("Consolas", 11f, FontStyle.Bold),
            TextAlign = ContentAlignment.MiddleCenter,
            Dock = DockStyle.Fill,
        };
        Controls.Add(lbl);

        _autoClose = new System.Windows.Forms.Timer { Interval = 3000 };
        _autoClose.Tick += (_, _) => { _autoClose.Stop(); Close(); };

        KeyDown += (_, _) => { _autoClose.Stop(); Close(); };
        KeyPress += (_, _) => { _autoClose.Stop(); Close(); };
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        _autoClose.Start();
    }
}
