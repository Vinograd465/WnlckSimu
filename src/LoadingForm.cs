using System.Text;

namespace Winlocker;

internal sealed class LoadingForm : Form
{
    private readonly TextBox _text;
    private readonly Label _pct;
    private readonly System.Windows.Forms.Timer _typer;
    private readonly System.Windows.Forms.Timer _progress;
    private readonly StringBuilder _target = new();
    private int _typed;
    private int _tick;
    private int _percent;
    public event Action? Finished;

    private const string Script =
        "CRITICAL_PROCESS_DIED\r\n" +
        "*** STOP: 0x000000EF (0xFFFFFFFFC0000005, 0xFFFFF800... )\r\n" +
        "Loading sector 0x00007FF... FAILED\r\n" +
        "Memory integrity check: FAILED at address 0xDEADBEEF\r\n" +
        "Kernel data inpage error — dumping physical memory...\r\n" +
        "SYSTEM HALTED — awaiting operator input\r\n";

    public LoadingForm()
    {
        FormBorderStyle = FormBorderStyle.None;
        WindowState = FormWindowState.Maximized;
        TopMost = true;
        ShowInTaskbar = false;
        BackColor = Color.Black;
        Cursor.Hide();

        _text = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            BorderStyle = BorderStyle.None,
            BackColor = Color.Black,
            ForeColor = Color.Red,
            Font = new Font("Consolas", 18f, FontStyle.Bold),
            Dock = DockStyle.Fill,
            ScrollBars = ScrollBars.None,
        };

        _pct = new Label
        {
            Text = "0%",
            ForeColor = Color.White,
            Font = new Font("Consolas", 20f, FontStyle.Bold),
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleCenter,
            Dock = DockStyle.Bottom,
            Height = 60,
        };

        Controls.Add(_text);
        Controls.Add(_pct);

        _typer = new System.Windows.Forms.Timer { Interval = 40 };
        _typer.Tick += TyperTick;
        _progress = new System.Windows.Forms.Timer { Interval = 80 };
        _progress.Tick += ProgressTick;
        _target.Append(Script);
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        _typer.Start();
        _progress.Start();
    }

    private void TyperTick(object? s, EventArgs e)
    {
        if (_typed >= _target.Length) { _typer.Stop(); return; }
        _text.AppendText(_target[_typed].ToString());
        _typed++;
    }

    private void ProgressTick(object? s, EventArgs e)
    {
        _tick++;
        if (_tick < 50) { _percent += Random.Shared.Next(0, 4); if (_percent > 99) _percent = 99; }
        else _percent = 100;
        _pct.Text = _percent + "%";
        if (_percent >= 100)
        {
            _progress.Stop();
            _typer.Stop();
            Finished?.Invoke();
        }
    }
}
