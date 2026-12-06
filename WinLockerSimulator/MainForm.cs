using System.Drawing.Drawing2D;

namespace WinLockerSimulator;

public sealed class MainForm : Form
{
    private const string DemoPassword = "4999283859393";
    private readonly System.Windows.Forms.Timer bootTimer = new() { Interval = 85 };
    private readonly System.Windows.Forms.Timer pulseTimer = new() { Interval = 500 };
    private readonly Label bootText = new();
    private readonly Label bootSub = new();
    private readonly Panel mainPanel = new();
    private readonly TextBox passwordBox = new();
    private readonly Label statusLabel = new();
    private readonly Label computerLabel = new();
    private int bootStep;
    private bool bootFinished;
    private bool pulse;

    public MainForm()
    {
        Text = "WinLocker Simulator";
        BackColor = Color.Black;
        ForeColor = Color.White;
        FormBorderStyle = FormBorderStyle.None;
        WindowState = FormWindowState.Maximized;
        TopMost = true;
        KeyPreview = true;
        ShowInTaskbar = true;
        MinimumSize = new Size(800, 600);
        BuildBootScreen();
        BuildMainScreen();
        bootTimer.Tick += BootTimer_Tick;
        pulseTimer.Tick += (_, _) => { pulse = !pulse; bootText.ForeColor = pulse ? Color.Red : Color.FromArgb(160, 0, 0); };
        KeyDown += MainForm_KeyDown;
        Shown += (_, _) => { bootTimer.Start(); pulseTimer.Start(); };
    }

    private void BuildBootScreen()
    {
        bootText.Dock = DockStyle.Fill;
        bootText.TextAlign = ContentAlignment.MiddleCenter;
        bootText.Font = new Font("Consolas", 25, FontStyle.Bold);
        bootText.ForeColor = Color.Red;
        bootText.Padding = new Padding(40);
        bootText.Text = "FATAL SYSTEM EVENT\n\nINITIALIZING STORAGE SCAN...";
        bootSub.Dock = DockStyle.Bottom;
        bootSub.Height = 90;
        bootSub.TextAlign = ContentAlignment.MiddleCenter;
        bootSub.Font = new Font("Consolas", 12);
        bootSub.ForeColor = Color.DarkRed;
        bootSub.Text = "SIMULATION MODE  |  NO SYSTEM CHANGES WILL BE MADE";
        Controls.Add(bootText);
        Controls.Add(bootSub);
    }

    private void BuildMainScreen()
    {
        mainPanel.Dock = DockStyle.Fill;
        mainPanel.BackColor = Color.FromArgb(0, 35, 105);
        mainPanel.Visible = false;
        mainPanel.Paint += (_, e) =>
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using var pen = new Pen(Color.FromArgb(150, 190, 235), 2);
            var r = mainPanel.ClientRectangle;
            r.Inflate(-28, -28);
            e.Graphics.DrawRectangle(pen, r);
            r.Inflate(-9, -9);
            using var pen2 = new Pen(Color.FromArgb(80, 145, 210), 1);
            e.Graphics.DrawRectangle(pen2, r);
        };

        var heading = new Label
        {
            Text = "ВАША СИСТЕМА ЗАШИФРОВАНА",
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 27, FontStyle.Bold),
            TextAlign = ContentAlignment.MiddleCenter,
            Dock = DockStyle.Top,
            Height = 105
        };
        var message = new Label
        {
            Text = "Это демонстрационный экран блокировки.\nНикакие файлы не зашифрованы и настройки Windows не изменены.\n\nВведите демонстрационный пароль для завершения.",
            ForeColor = Color.FromArgb(225, 235, 255),
            Font = new Font("Segoe UI", 13),
            TextAlign = ContentAlignment.MiddleCenter,
            Dock = DockStyle.Top,
            Height = 125
        };
        passwordBox.Width = 360;
        passwordBox.Font = new Font("Consolas", 18);
        passwordBox.UseSystemPasswordChar = true;
        passwordBox.MaxLength = 64;
        passwordBox.TextAlign = HorizontalAlignment.Center;
        passwordBox.PlaceholderText = "Введите пароль";
        passwordBox.Anchor = AnchorStyles.None;
        passwordBox.KeyDown += PasswordBox_KeyDown;

        var submit = new Button
        {
            Text = "ПОДТВЕРДИТЬ",
            Width = 190,
            Height = 42,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(15, 75, 150),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10, FontStyle.Bold),
            Anchor = AnchorStyles.None
        };
        submit.FlatAppearance.BorderColor = Color.LightSteelBlue;
        submit.Click += (_, _) => CheckPassword();

        statusLabel.Dock = DockStyle.Top;
        statusLabel.Height = 42;
        statusLabel.TextAlign = ContentAlignment.MiddleCenter;
        statusLabel.ForeColor = Color.MistyRose;
        statusLabel.Font = new Font("Segoe UI", 10);

        computerLabel.Dock = DockStyle.Bottom;
        computerLabel.Height = 42;
        computerLabel.TextAlign = ContentAlignment.MiddleCenter;
        computerLabel.ForeColor = Color.FromArgb(190, 215, 245);
        computerLabel.Font = new Font("Consolas", 10);
        computerLabel.Text = $"COMPUTER: {Environment.MachineName}";

        var center = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 7,
            BackColor = Color.Transparent,
            Padding = new Padding(30, 70, 30, 35)
        };
        center.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        center.RowStyles.Add(new RowStyle(SizeType.Percent, 30));
        center.RowStyles.Add(new RowStyle(SizeType.Absolute, 125));
        center.RowStyles.Add(new RowStyle(SizeType.Absolute, 52));
        center.RowStyles.Add(new RowStyle(SizeType.Absolute, 58));
        center.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
        center.RowStyles.Add(new RowStyle(SizeType.Percent, 70));
        center.RowStyles.Add(new RowStyle(SizeType.Absolute, 1));
        center.Controls.Add(heading, 0, 0);
        center.Controls.Add(message, 0, 1);
        var passwordHost = new Panel { Dock = DockStyle.Fill };
        passwordHost.Controls.Add(passwordBox);
        passwordHost.Resize += (_, _) => passwordBox.Location = new Point((passwordHost.Width - passwordBox.Width) / 2, 7);
        center.Controls.Add(passwordHost, 0, 2);
        var buttonHost = new Panel { Dock = DockStyle.Fill };
        buttonHost.Controls.Add(submit);
        buttonHost.Resize += (_, _) => submit.Location = new Point((buttonHost.Width - submit.Width) / 2, 5);
        center.Controls.Add(buttonHost, 0, 3);
        center.Controls.Add(statusLabel, 0, 4);
        mainPanel.Controls.Add(center);
        mainPanel.Controls.Add(computerLabel);
        Controls.Add(mainPanel);
    }

    private void BootTimer_Tick(object? sender, EventArgs e)
    {
        bootStep++;
        var percent = Math.Min(100, bootStep * 4);
        bootText.Text = $"FATAL SYSTEM EVENT\n\nSCANNING VOLUME: {percent:000}%\n{new string('█', percent / 5)}{new string('░', 20 - percent / 5)}\n\nCHECKING SECTOR INTEGRITY...";
        if (bootStep >= 25)
        {
            bootTimer.Stop();
            pulseTimer.Stop();
            bootFinished = true;
            bootText.Visible = false;
            bootSub.Visible = false;
            mainPanel.Visible = true;
            passwordBox.Focus();
        }
    }

    private void PasswordBox_KeyDown(object? sender, KeyEventArgs e)
    {
        if (e.KeyCode == Keys.Enter)
        {
            e.SuppressKeyPress = true;
            CheckPassword();
        }
    }

    private void CheckPassword()
    {
        if (passwordBox.Text == DemoPassword)
        {
            Close();
            return;
        }
        passwordBox.Clear();
        statusLabel.Text = "НЕВЕРНЫЙ ПАРОЛЬ. ПОПРОБУЙТЕ ЕЩЁ РАЗ.";
        passwordBox.Focus();
    }

    private void MainForm_KeyDown(object? sender, KeyEventArgs e)
    {
        // Only handles ordinary in-app close shortcuts. Windows security shortcuts remain available.
        if (e.Alt && e.KeyCode == Keys.F4)
        {
            e.SuppressKeyPress = true;
            ShowBypassNotice();
        }
    }

    private void ShowBypassNotice()
    {
        using var notice = new Form
        {
            Text = "Внимание",
            FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterScreen,
            Size = new Size(390, 145),
            MaximizeBox = false,
            MinimizeBox = false,
            ShowInTaskbar = false,
            TopMost = true,
            BackColor = Color.FromArgb(25, 25, 25),
            ForeColor = Color.Red,
            KeyPreview = true
        };
        var label = new Label
        {
            Dock = DockStyle.Fill,
            Text = "ОБНАРУЖЕНА ПОПЫТКА ЗАКРЫТИЯ СИМУЛЯТОРА!\n\nНажмите любую клавишу.",
            TextAlign = ContentAlignment.MiddleCenter,
            Font = new Font("Segoe UI", 11, FontStyle.Bold),
            ForeColor = Color.OrangeRed
        };
        notice.Controls.Add(label);
        notice.KeyDown += (_, _) => notice.Close();
        label.Click += (_, _) => notice.Close();
        notice.ShowDialog(this);
        passwordBox.Focus();
    }
}
