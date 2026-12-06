using System;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;

namespace WinLocker;

class BootForm : Form
{
    readonly Label _lbl;
    readonly System.Windows.Forms.Timer _t = new() { Interval = 120 };
    int _dots;

    public BootForm()
    {
        FormBorderStyle = FormBorderStyle.None;
        WindowState     = FormWindowState.Maximized;
        TopMost         = true;
        BackColor       = Color.Black;
        ShowInTaskbar   = false;
        StartPosition   = FormStartPosition.Manual;
        Bounds          = Screen.PrimaryScreen.Bounds;

        _lbl = new Label
        {
            Dock      = DockStyle.Fill,
            ForeColor = Color.Red,
            BackColor = Color.Black,
            Font      = new Font("Consolas", 22, FontStyle.Bold),
            TextAlign = ContentAlignment.MiddleCenter,
            Text      = ""
        };
        Controls.Add(_lbl);

        Shown += (_, _) =>
        {
            _t.Tick += (_, _) =>
            {
                _dots = (_dots + 1) % 4;
                _lbl.Text =
                    "SYSTEM FAULT\r\n" +
                    "LOADER ADDRESS MISMATCH 0x0000DEAD\r\n" +
                    "SECTOR 0x1A44 UNREADABLE\r\n\r\n" +
                    "recovering" + new string('.', _dots);
            };
            _t.Start();
            var tm = new System.Windows.Forms.Timer { Interval = 4000 };
            tm.Tick += (_, _) => { tm.Stop(); Close(); };
            tm.Start();
        };
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData) => true;
}
