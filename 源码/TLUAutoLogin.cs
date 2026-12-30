using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Globalization;
using System.IO;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using System.Xml.Serialization;
using Microsoft.Win32;

[assembly: AssemblyTitle("铜陵学院校园网自动登录")]
[assembly: AssemblyDescription("铜陵学院校园网 Dr.COM 自动登录与后台静默守护工具")]
[assembly: AssemblyProduct("TLUAutoLogin")]
[assembly: AssemblyVersion("2.0.0.0")]
[assembly: AssemblyFileVersion("2.0.0.0")]

namespace TLUAutoLogin
{
    public enum GatewayState
    {
        Online,
        Offline,
        Unreachable
    }

    public enum GuardStatusKind
    {
        Online,
        Idle,
        Paused,
        Error
    }

    public class GuardSnapshot
    {
        public GuardStatusKind Kind;
        public string Title;
        public string Subtitle;
        public string TrayTip;

        public GuardSnapshot(GuardStatusKind kind, string title, string subtitle, string trayTip)
        {
            Kind = kind;
            Title = title ?? "";
            Subtitle = subtitle ?? "";
            TrayTip = trayTip ?? "";
        }
    }

    public class StatusResult
    {
        public GatewayState State;
        public string Uid;
        public string Ip;
        public string Message;

        public StatusResult()
        {
            State = GatewayState.Unreachable;
            Uid = "";
            Ip = "";
            Message = "";
        }
    }

    public class LoginResult
    {
        public bool Success;
        public string Message;
        public bool IsCredentialOrAccountError;
        public bool IsUnreachable;

        public LoginResult()
        {
            Success = false;
            Message = "";
            IsCredentialOrAccountError = false;
            IsUnreachable = false;
        }
    }

    public class LogoutResult
    {
        public bool Success;
        public string Message;

        public LogoutResult()
        {
            Success = false;
            Message = "";
        }
    }

    internal static class NativeMethods
    {
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19;
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        private const int DWMWA_WINDOW_CORNER_PREFERENCE = 33;
        private const int DWMWA_CAPTION_COLOR = 35;
        private const int DWMWCP_ROUND = 2;

        [DllImport("user32.dll")]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

        [DllImport("shcore.dll")]
        private static extern int SetProcessDpiAwareness(int awareness);

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        public static extern bool DestroyIcon(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetProcessWorkingSetSize(IntPtr hProcess, IntPtr dwMinimumWorkingSetSize, IntPtr dwMaximumWorkingSetSize);

        [DllImport("user32.dll")]
        public static extern bool SetForegroundWindow(IntPtr hWnd);

        public static void EnableHighDpi()
        {
            try
            {
                // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
                if (SetProcessDpiAwarenessContext(new IntPtr(-4)))
                {
                    return;
                }
            }
            catch
            {
            }

            try
            {
                // PROCESS_PER_MONITOR_DPI_AWARE = 2
                if (SetProcessDpiAwareness(2) == 0)
                {
                    return;
                }
            }
            catch
            {
            }

            try
            {
                SetProcessDPIAware();
            }
            catch
            {
            }
        }

        public static void ApplyWin11WindowStyle(IntPtr hwnd, bool isDark, Color captionColor)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                int darkVal = isDark ? 1 : 0;
                if (DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref darkVal, sizeof(int)) != 0)
                {
                    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref darkVal, sizeof(int));
                }
            }
            catch
            {
            }

            try
            {
                int corner = DWMWCP_ROUND;
                DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ref corner, sizeof(int));
            }
            catch
            {
            }

            try
            {
                int colorRef = (captionColor.B << 16) | (captionColor.G << 8) | captionColor.R;
                DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, ref colorRef, sizeof(int));
            }
            catch
            {
            }
        }

        public static void TrimWorkingSet()
        {
            try
            {
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true);
                GC.WaitForPendingFinalizers();
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true);
                SetProcessWorkingSetSize(Process.GetCurrentProcess().Handle, new IntPtr(-1), new IntPtr(-1));
            }
            catch
            {
            }
        }
    }

    public class AppConfig
    {
        public string Username { get; set; }
        public string EncryptedPassword { get; set; }
        public string IspSuffix { get; set; }
        public string AllowedSsids { get; set; }
        public bool QuietHoursEnabled { get; set; }
        public string QuietStart { get; set; }
        public string QuietEnd { get; set; }
        public bool SkipQuietOnFriSat { get; set; }
        public int CheckIntervalSeconds { get; set; }
        public bool AutoStart { get; set; }

        private static readonly byte[] Entropy = new byte[] { 0x54, 0x4C, 0x55, 0x5F, 0x57, 0x4C, 0x41, 0x4E, 0x5F, 0x32, 0x30, 0x32, 0x36 };
        private const string RunRegKeyPath = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        private const string RunValueName = "TLUAutoLogin";

        public AppConfig()
        {
            Username = "";
            EncryptedPassword = "";
            IspSuffix = "@cmcc";
            AllowedSsids = "";
            QuietHoursEnabled = true;
            QuietStart = "22:30";
            QuietEnd = "06:00";
            SkipQuietOnFriSat = true;
            CheckIntervalSeconds = 60;
            AutoStart = false;
        }

        public AppConfig Clone()
        {
            AppConfig copy = new AppConfig();
            copy.Username = Username;
            copy.EncryptedPassword = EncryptedPassword;
            copy.IspSuffix = IspSuffix;
            copy.AllowedSsids = AllowedSsids;
            copy.QuietHoursEnabled = QuietHoursEnabled;
            copy.QuietStart = QuietStart;
            copy.QuietEnd = QuietEnd;
            copy.SkipQuietOnFriSat = SkipQuietOnFriSat;
            copy.CheckIntervalSeconds = CheckIntervalSeconds;
            copy.AutoStart = AutoStart;
            return copy;
        }

        public static string GetConfigFilePath()
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return Path.Combine(appData, "TLUAutoLogin", "config.xml");
        }

        public static string EncryptPassword(string plainText)
        {
            if (string.IsNullOrEmpty(plainText))
            {
                return "";
            }
            try
            {
                byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
                byte[] cipherBytes = ProtectedData.Protect(plainBytes, Entropy, DataProtectionScope.CurrentUser);
                return Convert.ToBase64String(cipherBytes);
            }
            catch
            {
                return "";
            }
        }

        public static string DecryptPassword(string encryptedBase64)
        {
            if (string.IsNullOrEmpty(encryptedBase64))
            {
                return "";
            }
            try
            {
                byte[] cipherBytes = Convert.FromBase64String(encryptedBase64);
                byte[] plainBytes = ProtectedData.Unprotect(cipherBytes, Entropy, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(plainBytes);
            }
            catch
            {
                return "";
            }
        }

        public string GetPlainPassword()
        {
            return DecryptPassword(EncryptedPassword);
        }

        public void SetPlainPassword(string plainText)
        {
            EncryptedPassword = EncryptPassword(plainText);
        }

        public static AppConfig Load()
        {
            string path = GetConfigFilePath();
            AppConfig cfg = new AppConfig();
            if (File.Exists(path))
            {
                try
                {
                    XmlSerializer serializer = new XmlSerializer(typeof(AppConfig));
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                    {
                        AppConfig loaded = serializer.Deserialize(fs) as AppConfig;
                        if (loaded != null)
                        {
                            cfg = loaded;
                        }
                    }
                }
                catch
                {
                    cfg = new AppConfig();
                }
            }

            if (cfg.Username == null) cfg.Username = "";
            if (cfg.EncryptedPassword == null) cfg.EncryptedPassword = "";
            if (cfg.IspSuffix == null) cfg.IspSuffix = "@cmcc";
            if (cfg.AllowedSsids == null) cfg.AllowedSsids = "";
            if (string.IsNullOrEmpty(cfg.QuietStart)) cfg.QuietStart = "22:30";
            if (string.IsNullOrEmpty(cfg.QuietEnd)) cfg.QuietEnd = "06:00";
            if (cfg.CheckIntervalSeconds < 15) cfg.CheckIntervalSeconds = 15;
            if (cfg.CheckIntervalSeconds > 3600) cfg.CheckIntervalSeconds = 3600;
            cfg.AutoStart = IsAutoStartRegistered();
            return cfg;
        }

        public bool Save(out string errorMsg)
        {
            errorMsg = "";
            try
            {
                string path = GetConfigFilePath();
                string dir = Path.GetDirectoryName(path);
                if (!Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                XmlSerializer serializer = new XmlSerializer(typeof(AppConfig));
                using (FileStream fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    serializer.Serialize(fs, this);
                }
                SetAutoStartRegistered(AutoStart);
                return true;
            }
            catch (Exception ex)
            {
                errorMsg = ex.Message;
                return false;
            }
        }

        public static bool IsAutoStartRegistered()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(RunRegKeyPath, false))
                {
                    if (key == null) return false;
                    object val = key.GetValue(RunValueName);
                    return val != null && !string.IsNullOrEmpty(val.ToString());
                }
            }
            catch
            {
                return false;
            }
        }

        public static void SetAutoStartRegistered(bool enabled)
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(RunRegKeyPath, true))
                {
                    if (key == null) return;
                    if (enabled)
                    {
                        string cmd = "\"" + Application.ExecutablePath + "\" --silent";
                        key.SetValue(RunValueName, cmd, RegistryValueKind.String);
                    }
                    else
                    {
                        if (key.GetValue(RunValueName) != null)
                        {
                            key.DeleteValue(RunValueName, false);
                        }
                    }
                }
            }
            catch
            {
            }
        }
    }

    public static class ScheduleHelper
    {
        public static bool TryParseHm(string hm, out TimeSpan result)
        {
            result = TimeSpan.Zero;
            if (string.IsNullOrEmpty(hm)) return false;
            string cleaned = hm.Trim().Replace('：', ':');
            DateTime dt;
            if (DateTime.TryParseExact(cleaned, new string[] { "H:mm", "HH:mm" }, CultureInfo.InvariantCulture, DateTimeStyles.None, out dt))
            {
                result = dt.TimeOfDay;
                return true;
            }
            return false;
        }

        public static string NormalizeHm(string raw, string fallback)
        {
            TimeSpan ts;
            if (TryParseHm(raw, out ts))
            {
                return string.Format("{0:00}:{1:00}", ts.Hours, ts.Minutes);
            }
            return fallback;
        }

        public static bool IsInQuietHours(DateTime now, bool enabled, string startHm, string endHm, bool skipFriSat)
        {
            if (!enabled) return false;

            TimeSpan start;
            TimeSpan end;
            if (!TryParseHm(startHm, out start) || !TryParseHm(endHm, out end))
            {
                return false;
            }
            if (start == end)
            {
                return false;
            }

            TimeSpan current = now.TimeOfDay;
            if (start > end)
            {
                if (current >= start)
                {
                    DayOfWeek eveningDay = now.DayOfWeek;
                    if (skipFriSat && (eveningDay == DayOfWeek.Friday || eveningDay == DayOfWeek.Saturday))
                    {
                        return false;
                    }
                    return true;
                }
                if (current < end)
                {
                    DayOfWeek eveningDay = now.AddDays(-1).DayOfWeek;
                    if (skipFriSat && (eveningDay == DayOfWeek.Friday || eveningDay == DayOfWeek.Saturday))
                    {
                        return false;
                    }
                    return true;
                }
                return false;
            }
            else
            {
                if (current >= start && current < end)
                {
                    DayOfWeek today = now.DayOfWeek;
                    if (skipFriSat && (today == DayOfWeek.Friday || today == DayOfWeek.Saturday))
                    {
                        return false;
                    }
                    return true;
                }
                return false;
            }
        }
    }

    public static class WifiHelper
    {
        private const int WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7;
        private const int WLAN_INTERFACE_STATE_CONNECTED = 1;

        [DllImport("wlanapi.dll")]
        private static extern int WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

        [DllImport("wlanapi.dll")]
        private static extern int WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

        [DllImport("wlanapi.dll")]
        private static extern int WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

        [DllImport("wlanapi.dll")]
        private static extern int WlanQueryInterface(IntPtr hClientHandle, ref Guid pInterfaceGuid, int OpCode, IntPtr pReserved, out uint pdwDataSize, out IntPtr ppData, IntPtr pWlanOpcodeValueType);

        [DllImport("wlanapi.dll")]
        private static extern void WlanFreeMemory(IntPtr pMemory);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WLAN_INTERFACE_INFO
        {
            public Guid InterfaceGuid;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string strInterfaceDescription;
            public int isState;
        }

        private static void AddUniqueSsid(List<string> ssids, string ssid)
        {
            if (string.IsNullOrEmpty(ssid)) return;
            string trimmed = ssid.Trim();
            if (trimmed.Length == 0) return;
            for (int k = 0; k < ssids.Count; k++)
            {
                if (string.Equals(ssids[k], trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }
            ssids.Add(trimmed);
        }

        private static List<string> GetSsidsFromWlanApi()
        {
            List<string> ssids = new List<string>();
            IntPtr clientHandle = IntPtr.Zero;
            IntPtr ifListPtr = IntPtr.Zero;

            try
            {
                uint negotiatedVersion;
                int openRet = WlanOpenHandle(2, IntPtr.Zero, out negotiatedVersion, out clientHandle);
                if (openRet != 0 || clientHandle == IntPtr.Zero)
                {
                    return ssids;
                }

                int enumRet = WlanEnumInterfaces(clientHandle, IntPtr.Zero, out ifListPtr);
                if (enumRet != 0 || ifListPtr == IntPtr.Zero)
                {
                    return ssids;
                }

                int count = Marshal.ReadInt32(ifListPtr, 0);
                int infoSize = Marshal.SizeOf(typeof(WLAN_INTERFACE_INFO));

                for (int i = 0; i < count; i++)
                {
                    IntPtr itemPtr = new IntPtr(ifListPtr.ToInt64() + 8 + (long)i * infoSize);
                    WLAN_INTERFACE_INFO info = (WLAN_INTERFACE_INFO)Marshal.PtrToStructure(itemPtr, typeof(WLAN_INTERFACE_INFO));
                    if (info.isState != WLAN_INTERFACE_STATE_CONNECTED)
                    {
                        continue;
                    }

                    IntPtr dataPtr = IntPtr.Zero;
                    try
                    {
                        uint dataSize;
                        Guid guid = info.InterfaceGuid;
                        int queryRet = WlanQueryInterface(clientHandle, ref guid, WLAN_INTF_OPCODE_CURRENT_CONNECTION, IntPtr.Zero, out dataSize, out dataPtr, IntPtr.Zero);
                        if (queryRet == 0 && dataPtr != IntPtr.Zero && dataSize >= 560)
                        {
                            uint ssidLen = (uint)Marshal.ReadInt32(dataPtr, 520);
                            string ssid = "";
                            if (ssidLen > 0 && ssidLen <= 32)
                            {
                                byte[] rawSsid = new byte[ssidLen];
                                Marshal.Copy(new IntPtr(dataPtr.ToInt64() + 524), rawSsid, 0, (int)ssidLen);
                                ssid = Encoding.UTF8.GetString(rawSsid).TrimEnd('\0');
                            }
                            if (string.IsNullOrEmpty(ssid))
                            {
                                ssid = Marshal.PtrToStringUni(new IntPtr(dataPtr.ToInt64() + 8));
                                if (ssid != null) ssid = ssid.TrimEnd('\0');
                            }
                            AddUniqueSsid(ssids, ssid);
                        }
                    }
                    finally
                    {
                        if (dataPtr != IntPtr.Zero)
                        {
                            WlanFreeMemory(dataPtr);
                        }
                    }
                }
            }
            catch
            {
            }
            finally
            {
                if (ifListPtr != IntPtr.Zero)
                {
                    WlanFreeMemory(ifListPtr);
                }
                if (clientHandle != IntPtr.Zero)
                {
                    WlanCloseHandle(clientHandle, IntPtr.Zero);
                }
            }

            return ssids;
        }

        private static List<string> GetSsidsFromWmi()
        {
            List<string> ssids = new List<string>();
            try
            {
                HashSet<string> wifiAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < interfaces.Length; i++)
                {
                    NetworkInterface ni = interfaces[i];
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && ni.OperationalStatus == OperationalStatus.Up)
                    {
                        if (!string.IsNullOrEmpty(ni.Name))
                        {
                            wifiAliases.Add(ni.Name);
                        }
                    }
                }
                if (wifiAliases.Count == 0)
                {
                    return ssids;
                }

                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("root\\StandardCimv2", "SELECT Name, InterfaceAlias FROM MSFT_NetConnectionProfile"))
                using (ManagementObjectCollection results = searcher.Get())
                {
                    foreach (ManagementObject obj in results)
                    {
                        try
                        {
                            object aliasObj = obj["InterfaceAlias"];
                            object nameObj = obj["Name"];
                            string alias = aliasObj != null ? aliasObj.ToString() : "";
                            string name = nameObj != null ? nameObj.ToString() : "";
                            if (wifiAliases.Contains(alias))
                            {
                                AddUniqueSsid(ssids, name);
                            }
                        }
                        finally
                        {
                            obj.Dispose();
                        }
                    }
                }
            }
            catch
            {
            }
            return ssids;
        }

        public static List<string> GetCurrentSsids()
        {
            List<string> ssids = GetSsidsFromWlanApi();
            if (ssids.Count == 0)
            {
                ssids = GetSsidsFromWmi();
            }
            return ssids;
        }

        public static bool IsSsidAllowed(string allowedCsv, List<string> currentSsids)
        {
            if (string.IsNullOrEmpty(allowedCsv) || allowedCsv.Trim().Length == 0)
            {
                return true;
            }
            if (currentSsids == null || currentSsids.Count == 0)
            {
                return false;
            }

            string[] tokens = allowedCsv.Split(new char[] { ',', '，', ';', '；' }, StringSplitOptions.RemoveEmptyEntries);
            List<string> allowedList = new List<string>();
            for (int i = 0; i < tokens.Length; i++)
            {
                string trimmed = tokens[i].Trim();
                if (trimmed.Length > 0)
                {
                    allowedList.Add(trimmed);
                }
            }
            if (allowedList.Count == 0)
            {
                return true;
            }

            for (int i = 0; i < currentSsids.Count; i++)
            {
                for (int j = 0; j < allowedList.Count; j++)
                {
                    if (string.Equals(currentSsids[i], allowedList[j], StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
            return false;
        }
    }

    public static class DrComClient
    {
        private const string BaseUrl = "http://10.102.2.2";
        private static readonly Random Rng = new Random();

        private static string NextRand()
        {
            lock (Rng)
            {
                return Rng.Next(1000, 99999).ToString(CultureInfo.InvariantCulture);
            }
        }

        private static string HttpGet(string url, int timeoutMs)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET";
            req.Proxy = null;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.KeepAlive = false;
            req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TLUAutoLogin/2.0";

            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (Stream stream = resp.GetResponseStream())
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] buffer = new byte[4096];
                int read;
                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    ms.Write(buffer, 0, read);
                }
                byte[] bytes = ms.ToArray();
                try
                {
                    return Encoding.GetEncoding("GBK").GetString(bytes);
                }
                catch
                {
                    return Encoding.UTF8.GetString(bytes);
                }
            }
        }

        public static Dictionary<string, object> ParseJsonp(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return null;
            int left = raw.IndexOf('(');
            int right = raw.LastIndexOf(')');
            if (left < 0 || right <= left) return null;

            string json = raw.Substring(left + 1, right - left - 1).Trim();
            if (string.IsNullOrEmpty(json)) return null;

            JavaScriptSerializer serializer = new JavaScriptSerializer();
            return serializer.Deserialize<Dictionary<string, object>>(json);
        }

        private static string GetStr(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val) && val != null)
            {
                return val.ToString();
            }
            return "";
        }

        private static bool IsResultSuccess(Dictionary<string, object> dict)
        {
            string res = GetStr(dict, "result").Trim().ToLowerInvariant();
            return res == "1" || res == "ok";
        }

        public static StatusResult ParseStatusResponse(string raw)
        {
            StatusResult sr = new StatusResult();
            Dictionary<string, object> dict = ParseJsonp(raw);
            if (dict == null)
            {
                sr.State = GatewayState.Unreachable;
                sr.Message = "网关返回格式非 Dr.COM JSONP";
                return sr;
            }

            sr.Uid = GetStr(dict, "uid").Trim();
            sr.Ip = GetStr(dict, "v46ip").Trim();
            if (string.IsNullOrEmpty(sr.Ip))
            {
                sr.Ip = GetStr(dict, "ss5").Trim();
            }

            if (IsResultSuccess(dict))
            {
                sr.State = GatewayState.Online;
                sr.Message = "校园网在线";
            }
            else
            {
                sr.State = GatewayState.Offline;
                sr.Message = "校园网未登录";
            }
            return sr;
        }

        public static LoginResult ParseLoginResponse(string raw)
        {
            LoginResult lr = new LoginResult();
            Dictionary<string, object> dict = ParseJsonp(raw);
            if (dict == null)
            {
                lr.Success = false;
                lr.Message = "登录响应解析失败";
                return lr;
            }

            if (IsResultSuccess(dict))
            {
                lr.Success = true;
                lr.Message = "登录成功";
                return lr;
            }

            string msgCode = GetStr(dict, "msg").Trim();
            string msga = GetStr(dict, "msga").Trim();
            string xip = GetStr(dict, "xip").Trim();
            string mac = GetStr(dict, "mac").Trim();

            int code;
            if (!int.TryParse(msgCode, out code))
            {
                code = -1;
            }

            switch (code)
            {
                case 0:
                case 1:
                    if (string.IsNullOrEmpty(msga))
                    {
                        lr.Message = "账号或密码不对，或所选出口与账号不匹配";
                        lr.IsCredentialOrAccountError = true;
                    }
                    else if (msga == "error0")
                    {
                        lr.Message = "本 IP 不允许 Web 方式登录";
                        lr.IsCredentialOrAccountError = true;
                    }
                    else if (msga == "error1")
                    {
                        lr.Message = "本账号不允许 Web 方式登录";
                        lr.IsCredentialOrAccountError = true;
                    }
                    else if (msga == "error2")
                    {
                        lr.Message = "本账号不允许修改密码";
                    }
                    else if (msga.IndexOf("VLANID", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        lr.Message = "用户首次登录需先到网页端/自助服务修改默认密码";
                        lr.IsCredentialOrAccountError = true;
                    }
                    else
                    {
                        lr.Message = string.Format("登录失败：{0}", msga);
                        if (msga.IndexOf("密码", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            msga.IndexOf("账号", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            msga.IndexOf("认证", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            msga.IndexOf("在线", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            lr.IsCredentialOrAccountError = true;
                        }
                    }
                    break;
                case 2:
                    lr.Message = string.IsNullOrEmpty(xip) && string.IsNullOrEmpty(mac)
                        ? "该账号正在其他设备使用中（在线数超限）"
                        : string.Format("该账号正在使用中（IP:{0} MAC:{1}）", xip, mac);
                    lr.IsCredentialOrAccountError = true;
                    break;
                case 3:
                    lr.Message = string.IsNullOrEmpty(xip)
                        ? "本账号只能在指定 IP 地址使用"
                        : string.Format("本账号只能在指定地址使用（{0}）", xip);
                    lr.IsCredentialOrAccountError = true;
                    break;
                case 4:
                    lr.Message = "本账号费用超支或时长/流量超过限制";
                    lr.IsCredentialOrAccountError = true;
                    break;
                case 5:
                    lr.Message = "本账号已暂停使用";
                    lr.IsCredentialOrAccountError = true;
                    break;
                case 6:
                    lr.Message = "系统缓存太满，请稍后再试";
                    break;
                case 11:
                    lr.Message = string.IsNullOrEmpty(mac)
                        ? "本账号只能在指定 MAC 地址使用"
                        : string.Format("本账号只能在指定地址使用（MAC:{0}）", mac);
                    lr.IsCredentialOrAccountError = true;
                    break;
                case 15:
                    lr.Success = true;
                    lr.Message = "登录成功";
                    break;
                default:
                    lr.Message = string.IsNullOrEmpty(msga)
                        ? "账号、密码或出口类型有误，登录被拒绝"
                        : string.Format("登录失败（msg={0}）：{1}", msgCode, msga);
                    lr.IsCredentialOrAccountError = true;
                    break;
            }
            return lr;
        }

        public static LogoutResult ParseLogoutResponse(string raw)
        {
            LogoutResult res = new LogoutResult();
            Dictionary<string, object> dict = ParseJsonp(raw);
            if (dict == null)
            {
                res.Success = false;
                res.Message = "注销响应解析失败";
                return res;
            }
            if (IsResultSuccess(dict) || GetStr(dict, "msg").Trim() == "14")
            {
                res.Success = true;
                res.Message = "已成功注销校园网";
            }
            else
            {
                res.Success = false;
                res.Message = "注销未成功（可能当前本就未登录）";
            }
            return res;
        }

        public static StatusResult CheckStatus()
        {
            string url = string.Format("{0}/drcom/chkstatus?callback=dr1002&v={1}", BaseUrl, NextRand());
            try
            {
                string raw = HttpGet(url, 2500);
                return ParseStatusResponse(raw);
            }
            catch (Exception ex)
            {
                StatusResult sr = new StatusResult();
                sr.State = GatewayState.Unreachable;
                sr.Message = ex.Message;
                return sr;
            }
        }

        public static LoginResult Login(string username, string password, string ispSuffix)
        {
            if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
            {
                LoginResult emptyErr = new LoginResult();
                emptyErr.Success = false;
                emptyErr.Message = "请先填写账号和密码";
                emptyErr.IsCredentialOrAccountError = true;
                return emptyErr;
            }

            string cleanUser = username.Trim();
            string fullUser = (!string.IsNullOrEmpty(ispSuffix) && !cleanUser.Contains("@"))
                ? cleanUser + ispSuffix
                : cleanUser;

            string url = string.Format(
                "{0}/drcom/login?callback=dr1003&DDDDD={1}&upass={2}&0MKKey=123456&R1=0&R3=0&R6=0&para=00&v6ip=&v={3}",
                BaseUrl,
                Uri.EscapeDataString(fullUser),
                Uri.EscapeDataString(password),
                NextRand());

            try
            {
                string raw = HttpGet(url, 4000);
                return ParseLoginResponse(raw);
            }
            catch (Exception ex)
            {
                LoginResult err = new LoginResult();
                err.Success = false;
                err.IsUnreachable = true;
                err.Message = string.Format("无法连接 10.102.2.2（{0}）", ex.Message);
                return err;
            }
        }

        public static LogoutResult Logout()
        {
            string url = string.Format("{0}/drcom/logout?callback=dr1004&v={1}", BaseUrl, NextRand());
            try
            {
                string raw = HttpGet(url, 3500);
                return ParseLogoutResponse(raw);
            }
            catch (Exception ex)
            {
                LogoutResult res = new LogoutResult();
                res.Success = false;
                res.Message = string.Format("注销失败：{0}", ex.Message);
                return res;
            }
        }
    }

    /// <summary>
    /// 纯后台无窗口守护引擎：托盘模式下不依赖任何 WinForms 控件或窗口句柄。
    /// </summary>
    public class CampusGuardEngine : IDisposable
    {
        private readonly object _stateLock = new object();
        private readonly List<string> _logs = new List<string>();
        private AppConfig _config;
        private GuardSnapshot _status;
        private System.Threading.Timer _pollTimer;
        private System.Threading.Timer _debounceTimer;
        private int _isChecking;
        private int _credentialFailCount;
        private string _lastAutoKey = "";
        private bool _disposed;

        public event Action<GuardSnapshot> StatusChanged;
        public event Action<string> LogAdded;
        public event Action NeedCredentialsPrompt;

        public CampusGuardEngine()
        {
            _config = AppConfig.Load();
            _status = new GuardSnapshot(GuardStatusKind.Idle, "等待初始化检测", "正在检查当前校园网连接状态...", "初始化中");
        }

        public void Start()
        {
            int intervalMs = Math.Max(15, Math.Min(3600, _config.CheckIntervalSeconds)) * 1000;
            _pollTimer = new System.Threading.Timer(OnPollTimerTick, null, intervalMs, intervalMs);
            _debounceTimer = new System.Threading.Timer(OnDebounceTimerTick, null, Timeout.Infinite, Timeout.Infinite);

            NetworkChange.NetworkAvailabilityChanged += OnNetworkChanged;
            NetworkChange.NetworkAddressChanged += OnNetworkChanged;
            SystemEvents.PowerModeChanged += OnPowerModeChanged;

            if (!string.IsNullOrEmpty(_config.Username) && !string.IsNullOrEmpty(_config.GetPlainPassword()))
            {
                TriggerAutoCheck();
            }
            else
            {
                PublishStatus(new GuardSnapshot(
                    GuardStatusKind.Idle,
                    "尚未配置校园网账号",
                    "请填写学号、密码并选择宽带出口后保存",
                    "未配置账号"));
                AddLog("首次使用：请填写学号和密码，点击「保存并登录」。");
            }
        }

        public AppConfig GetConfigSnapshot()
        {
            lock (_stateLock)
            {
                return _config.Clone();
            }
        }

        public GuardSnapshot GetStatusSnapshot()
        {
            lock (_stateLock)
            {
                return _status;
            }
        }

        public string[] GetLogSnapshot()
        {
            lock (_stateLock)
            {
                return _logs.ToArray();
            }
        }

        public bool SaveConfig(AppConfig newConfig, out string errMsg)
        {
            if (!newConfig.Save(out errMsg))
            {
                return false;
            }

            lock (_stateLock)
            {
                _config = newConfig.Clone();
                _credentialFailCount = 0;
                _lastAutoKey = "";
            }

            if (_pollTimer != null)
            {
                int intervalMs = Math.Max(15, Math.Min(3600, newConfig.CheckIntervalSeconds)) * 1000;
                _pollTimer.Change(intervalMs, intervalMs);
            }
            return true;
        }

        public void AddLog(string message)
        {
            if (string.IsNullOrEmpty(message)) return;
            string line = string.Format("[{0}] {1}", DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture), message);
            lock (_stateLock)
            {
                _logs.Add(line);
                while (_logs.Count > 120)
                {
                    _logs.RemoveAt(0);
                }
            }

            Action<string> handler = LogAdded;
            if (handler != null)
            {
                handler(line);
            }
        }

        private void PublishStatus(GuardSnapshot snapshot)
        {
            lock (_stateLock)
            {
                _status = snapshot;
            }

            Action<GuardSnapshot> handler = StatusChanged;
            if (handler != null)
            {
                handler(snapshot);
            }
        }

        private void UpdateAutoState(string stateKey, GuardSnapshot snapshot, string logMessage)
        {
            PublishStatus(snapshot);
            bool changed = false;
            lock (_stateLock)
            {
                if (!string.Equals(_lastAutoKey, stateKey, StringComparison.Ordinal))
                {
                    _lastAutoKey = stateKey;
                    changed = true;
                }
            }
            if (changed && !string.IsNullOrEmpty(logMessage))
            {
                AddLog(logMessage);
            }
        }

        private void OnPollTimerTick(object state)
        {
            if (_disposed) return;
            TriggerAutoCheck();
        }

        private void OnDebounceTimerTick(object state)
        {
            if (_disposed) return;
            lock (_stateLock)
            {
                _lastAutoKey = "";
            }
            TriggerAutoCheck();
        }

        private void OnNetworkChanged(object sender, EventArgs e)
        {
            if (_disposed) return;
            if (_debounceTimer != null)
            {
                try
                {
                    _debounceTimer.Change(3000, Timeout.Infinite);
                }
                catch
                {
                }
            }
        }

        private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e)
        {
            if (_disposed) return;
            if (e.Mode == PowerModes.Resume && _debounceTimer != null)
            {
                try
                {
                    _debounceTimer.Change(3500, Timeout.Infinite);
                }
                catch
                {
                }
            }
        }

        public void TriggerAutoCheck()
        {
            if (_disposed) return;
            if (Interlocked.CompareExchange(ref _isChecking, 1, 0) != 0)
            {
                return;
            }

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    ExecuteAutoCheck();
                }
                finally
                {
                    Interlocked.Exchange(ref _isChecking, 0);
                }
            });
        }

        private void ExecuteAutoCheck()
        {
            AppConfig cfg = GetConfigSnapshot();
            string user = cfg.Username;
            string pass = cfg.GetPlainPassword();
            if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(pass))
            {
                return;
            }

            if (ScheduleHelper.IsInQuietHours(DateTime.Now, cfg.QuietHoursEnabled, cfg.QuietStart, cfg.QuietEnd, cfg.SkipQuietOnFriSat))
            {
                UpdateAutoState("quiet",
                    new GuardSnapshot(
                        GuardStatusKind.Paused,
                        "夜间暂停中",
                        string.Format("{0} ～ {1} 静默休眠，手动仍可随时登录", cfg.QuietStart, cfg.QuietEnd),
                        "夜间暂停自动重连"),
                    "已进入夜间暂停时段，后台静默休眠。");
                return;
            }

            if (!string.IsNullOrEmpty(cfg.AllowedSsids) && cfg.AllowedSsids.Trim().Length > 0)
            {
                List<string> currentSsids = WifiHelper.GetCurrentSsids();
                if (!WifiHelper.IsSsidAllowed(cfg.AllowedSsids, currentSsids))
                {
                    string curDesc = currentSsids.Count == 0 ? "无 Wi-Fi" : string.Join(", ", currentSsids.ToArray());
                    UpdateAutoState("ssid:" + curDesc,
                        new GuardSnapshot(
                            GuardStatusKind.Paused,
                            "非指定 Wi-Fi · 静默待机",
                            string.Format("当前连接：{0}（不在校园网白名单内）", curDesc),
                            "非校园网 Wi-Fi，静默待机"),
                        string.Format("当前网络（{0}）不在指定 Wi-Fi 白名单内，暂停自动重连。", curDesc));
                    return;
                }
            }

            int failCount;
            lock (_stateLock)
            {
                failCount = _credentialFailCount;
            }
            if (failCount >= 3)
            {
                UpdateAutoState("backoff",
                    new GuardSnapshot(
                        GuardStatusKind.Error,
                        "已暂停自动重试",
                        "账号或密码连续出错 3 次，请核对后点击「保存并登录」",
                        "账号错误已暂停"),
                    null);
                return;
            }

            StatusResult sr = DrComClient.CheckStatus();
            if (sr.State == GatewayState.Online)
            {
                lock (_stateLock)
                {
                    _credentialFailCount = 0;
                }
                string sub = string.IsNullOrEmpty(sr.Uid)
                    ? "已通过 Dr.COM 认证，后台持续守护中"
                    : (string.IsNullOrEmpty(sr.Ip)
                        ? string.Format("当前账号：{0} · 后台守护中", sr.Uid)
                        : string.Format("当前账号：{0} · IP {1}", sr.Uid, sr.Ip));
                string tip = string.IsNullOrEmpty(sr.Uid) ? "校园网在线" : string.Format("校园网在线 ({0})", sr.Uid);
                UpdateAutoState("online:" + sr.Uid + ":" + sr.Ip,
                    new GuardSnapshot(GuardStatusKind.Online, "校园网在线", sub, tip),
                    "检测到校园网在线，继续后台守护。");
                return;
            }

            if (sr.State == GatewayState.Unreachable)
            {
                UpdateAutoState("unreachable",
                    new GuardSnapshot(
                        GuardStatusKind.Paused,
                        "未检测到校园网网关",
                        "当前可能使用手机热点/外部网络，或被 Clash TUN 拦截",
                        "未检测到校园网网关"),
                    "访问 10.102.2.2 无响应（热点/外网或 TUN 未排除 10.102.2.2/32），静默待机。");
                return;
            }

            PublishStatus(new GuardSnapshot(GuardStatusKind.Idle, "正在自动登录...", "检测到校园网离线，正在向 10.102.2.2 认证", "正在自动登录..."));
            AddLog("检测到校园网未登录，正在自动认证...");

            LoginResult lr = DrComClient.Login(user, pass, cfg.IspSuffix);
            if (lr.Success)
            {
                lock (_stateLock)
                {
                    _credentialFailCount = 0;
                }
                StatusResult after = DrComClient.CheckStatus();
                string sub = (after.State == GatewayState.Online && !string.IsNullOrEmpty(after.Ip))
                    ? string.Format("当前账号：{0} · IP {1}", string.IsNullOrEmpty(after.Uid) ? user : after.Uid, after.Ip)
                    : "自动认证成功，后台持续守护中";
                UpdateAutoState("online:after_login",
                    new GuardSnapshot(GuardStatusKind.Online, "校园网在线", sub, "校园网在线"),
                    "自动登录成功！");
            }
            else
            {
                int nowFail;
                lock (_stateLock)
                {
                    if (lr.IsCredentialOrAccountError)
                    {
                        _credentialFailCount++;
                    }
                    nowFail = _credentialFailCount;
                    _lastAutoKey = "fail:" + lr.Message;
                }

                string failMsg = lr.Message;
                if (nowFail >= 3)
                {
                    failMsg += "（已连续 3 次出错，暂停自动重试）";
                }
                PublishStatus(new GuardSnapshot(GuardStatusKind.Error, "自动登录失败", failMsg, "自动登录失败"));
                AddLog("自动登录失败：" + failMsg);
            }
        }

        public void TriggerManualLogin()
        {
            AppConfig cfg = GetConfigSnapshot();
            string user = cfg.Username;
            string pass = cfg.GetPlainPassword();
            string suffix = cfg.IspSuffix;

            if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(pass))
            {
                Action prompt = NeedCredentialsPrompt;
                if (prompt != null)
                {
                    prompt();
                }
                return;
            }

            PublishStatus(new GuardSnapshot(GuardStatusKind.Idle, "正在登录校园网...", "正在连接认证网关 10.102.2.2", "正在登录..."));
            ThreadPool.QueueUserWorkItem(delegate
            {
                lock (_stateLock)
                {
                    _credentialFailCount = 0;
                    _lastAutoKey = "";
                }

                StatusResult sr = DrComClient.CheckStatus();
                if (sr.State == GatewayState.Online)
                {
                    string sub = string.IsNullOrEmpty(sr.Uid)
                        ? "当前已在线，无需重复登录"
                        : string.Format("当前账号：{0} · IP {1}", sr.Uid, sr.Ip);
                    PublishStatus(new GuardSnapshot(GuardStatusKind.Online, "校园网已在线", sub, "校园网在线"));
                    AddLog(string.IsNullOrEmpty(sr.Uid) ? "校园网已在线，无需重复登录。" : string.Format("校园网已在线（账号 {0}，IP {1}）。", sr.Uid, sr.Ip));
                    return;
                }

                LoginResult lr = DrComClient.Login(user, pass, suffix);
                if (lr.Success)
                {
                    StatusResult after = DrComClient.CheckStatus();
                    string sub = (after.State == GatewayState.Online && !string.IsNullOrEmpty(after.Ip))
                        ? string.Format("当前账号：{0} · IP {1}", string.IsNullOrEmpty(after.Uid) ? user : after.Uid, after.Ip)
                        : "认证成功，已切换至后台守护";
                    PublishStatus(new GuardSnapshot(GuardStatusKind.Online, "校园网在线", sub, "校园网在线"));
                    AddLog("手动登录成功！");
                }
                else
                {
                    PublishStatus(new GuardSnapshot(GuardStatusKind.Error, "登录失败", lr.Message, "登录失败"));
                    AddLog("手动登录失败：" + lr.Message);
                    if (lr.IsUnreachable)
                    {
                        AddLog("排查建议：1) 确认已连接校园网；2) 若开启 Clash/Mihomo TUN，请排除 10.102.2.2/32。");
                    }
                }
            });
        }

        public void TriggerLogout()
        {
            PublishStatus(new GuardSnapshot(GuardStatusKind.Idle, "正在注销校园网...", "正在向 10.102.2.2 发送下线请求", "正在注销..."));
            ThreadPool.QueueUserWorkItem(delegate
            {
                LogoutResult res = DrComClient.Logout();
                if (res.Success)
                {
                    PublishStatus(new GuardSnapshot(GuardStatusKind.Paused, "已注销校园网", "当前已手动下线，可随时点击「保存并登录」重连", "已注销"));
                    AddLog(res.Message);
                }
                else
                {
                    PublishStatus(new GuardSnapshot(GuardStatusKind.Error, "注销未成功", res.Message, "注销未成功"));
                    AddLog(res.Message);
                }
            });
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            NetworkChange.NetworkAvailabilityChanged -= OnNetworkChanged;
            NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
            SystemEvents.PowerModeChanged -= OnPowerModeChanged;
            if (_pollTimer != null) _pollTimer.Dispose();
            if (_debounceTimer != null) _debounceTimer.Dispose();
        }
    }

    internal class FluentTheme
    {
        public bool IsDark;
        public Color WindowBg;
        public Color CardBg;
        public Color CardBorder;
        public Color Divider;
        public Color InputBg;
        public Color InputBorder;
        public Color InputFocusBorder;
        public Color TextPrimary;
        public Color TextSecondary;
        public Color TextMuted;
        public Color Accent;
        public Color AccentHover;
        public Color AccentPressed;
        public Color AccentText;
        public Color SubtleBg;
        public Color SubtleHover;
        public Color SubtlePressed;
        public Color SubtleBorder;
        public Color ToggleOffBg;
        public Color ToggleOffBorder;
        public Color ToggleOffKnob;
        public Color SegmentedTrack;
        public Color SegmentedSelected;
        public Color LogBg;

        public Color StatusOnline;
        public Color StatusOnlineBg;
        public Color StatusIdle;
        public Color StatusIdleBg;
        public Color StatusPaused;
        public Color StatusPausedBg;
        public Color StatusError;
        public Color StatusErrorBg;

        public static bool IsSystemDarkMode()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", false))
                {
                    if (key != null)
                    {
                        object val = key.GetValue("AppsUseLightTheme");
                        if (val is int)
                        {
                            return ((int)val) == 0;
                        }
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        public static FluentTheme CreateCurrent()
        {
            return IsSystemDarkMode() ? CreateDark() : CreateLight();
        }

        public static FluentTheme CreateLight()
        {
            FluentTheme t = new FluentTheme();
            t.IsDark = false;
            t.WindowBg = Color.FromArgb(243, 243, 243);
            t.CardBg = Color.FromArgb(255, 255, 255);
            t.CardBorder = Color.FromArgb(229, 229, 229);
            t.Divider = Color.FromArgb(236, 236, 236);
            t.InputBg = Color.FromArgb(255, 255, 255);
            t.InputBorder = Color.FromArgb(209, 209, 209);
            t.InputFocusBorder = Color.FromArgb(0, 103, 192);
            t.TextPrimary = Color.FromArgb(26, 26, 26);
            t.TextSecondary = Color.FromArgb(95, 95, 95);
            t.TextMuted = Color.FromArgb(132, 132, 132);
            t.Accent = Color.FromArgb(0, 103, 192);
            t.AccentHover = Color.FromArgb(25, 117, 197);
            t.AccentPressed = Color.FromArgb(0, 90, 158);
            t.AccentText = Color.White;
            t.SubtleBg = Color.FromArgb(251, 251, 251);
            t.SubtleHover = Color.FromArgb(242, 242, 242);
            t.SubtlePressed = Color.FromArgb(233, 233, 233);
            t.SubtleBorder = Color.FromArgb(214, 214, 214);
            t.ToggleOffBg = Color.FromArgb(255, 255, 255);
            t.ToggleOffBorder = Color.FromArgb(138, 138, 138);
            t.ToggleOffKnob = Color.FromArgb(95, 95, 95);
            t.SegmentedTrack = Color.FromArgb(240, 240, 240);
            t.SegmentedSelected = Color.FromArgb(255, 255, 255);
            t.LogBg = Color.FromArgb(249, 249, 249);

            t.StatusOnline = Color.FromArgb(15, 123, 15);
            t.StatusOnlineBg = Color.FromArgb(223, 246, 221);
            t.StatusIdle = Color.FromArgb(0, 103, 192);
            t.StatusIdleBg = Color.FromArgb(229, 241, 251);
            t.StatusPaused = Color.FromArgb(96, 94, 92);
            t.StatusPausedBg = Color.FromArgb(237, 235, 233);
            t.StatusError = Color.FromArgb(196, 43, 28);
            t.StatusErrorBg = Color.FromArgb(253, 231, 233);
            return t;
        }

        public static FluentTheme CreateDark()
        {
            FluentTheme t = new FluentTheme();
            t.IsDark = true;
            t.WindowBg = Color.FromArgb(32, 32, 32);
            t.CardBg = Color.FromArgb(43, 43, 43);
            t.CardBorder = Color.FromArgb(58, 58, 58);
            t.Divider = Color.FromArgb(56, 56, 56);
            t.InputBg = Color.FromArgb(36, 36, 36);
            t.InputBorder = Color.FromArgb(74, 74, 74);
            t.InputFocusBorder = Color.FromArgb(96, 205, 255);
            t.TextPrimary = Color.FromArgb(245, 245, 245);
            t.TextSecondary = Color.FromArgb(197, 197, 197);
            t.TextMuted = Color.FromArgb(148, 148, 148);
            t.Accent = Color.FromArgb(76, 194, 255);
            t.AccentHover = Color.FromArgb(96, 205, 255);
            t.AccentPressed = Color.FromArgb(59, 178, 238);
            t.AccentText = Color.FromArgb(16, 16, 16);
            t.SubtleBg = Color.FromArgb(52, 52, 52);
            t.SubtleHover = Color.FromArgb(62, 62, 62);
            t.SubtlePressed = Color.FromArgb(46, 46, 46);
            t.SubtleBorder = Color.FromArgb(76, 76, 76);
            t.ToggleOffBg = Color.FromArgb(43, 43, 43);
            t.ToggleOffBorder = Color.FromArgb(158, 158, 158);
            t.ToggleOffKnob = Color.FromArgb(204, 204, 204);
            t.SegmentedTrack = Color.FromArgb(34, 34, 34);
            t.SegmentedSelected = Color.FromArgb(60, 60, 60);
            t.LogBg = Color.FromArgb(25, 25, 25);

            t.StatusOnline = Color.FromArgb(108, 203, 95);
            t.StatusOnlineBg = Color.FromArgb(30, 54, 32);
            t.StatusIdle = Color.FromArgb(96, 205, 255);
            t.StatusIdleBg = Color.FromArgb(25, 48, 66);
            t.StatusPaused = Color.FromArgb(182, 182, 182);
            t.StatusPausedBg = Color.FromArgb(54, 54, 54);
            t.StatusError = Color.FromArgb(255, 153, 164);
            t.StatusErrorBg = Color.FromArgb(68, 39, 38);
            return t;
        }

        public static GraphicsPath CreateRoundedRect(RectangleF rect, float radius)
        {
            GraphicsPath path = new GraphicsPath();
            float d = radius * 2f;
            if (d <= 0.1f)
            {
                path.AddRectangle(rect);
                return path;
            }
            if (d > rect.Width) d = rect.Width;
            if (d > rect.Height) d = rect.Height;
            path.AddArc(rect.X, rect.Y, d, d, 180, 90);
            path.AddArc(rect.Right - d, rect.Y, d, d, 270, 90);
            path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
            path.AddArc(rect.X, rect.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }
    }

    internal class FluentCard : Panel
    {
        private readonly FluentTheme _theme;
        private readonly float _radius;

        public FluentCard(FluentTheme theme, float radius)
        {
            _theme = theme;
            _radius = radius;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = theme.CardBg;
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Color parentBg = Parent != null ? Parent.BackColor : _theme.WindowBg;
            using (SolidBrush bg = new SolidBrush(parentBg))
            {
                e.Graphics.FillRectangle(bg, ClientRectangle);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            RectangleF rect = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (GraphicsPath path = FluentTheme.CreateRoundedRect(rect, _radius))
            using (SolidBrush fill = new SolidBrush(_theme.CardBg))
            using (Pen border = new Pen(_theme.CardBorder, 1f))
            {
                e.Graphics.FillPath(fill, path);
                e.Graphics.DrawPath(border, path);
            }
        }
    }

    internal enum FluentButtonKind
    {
        Primary,
        Secondary,
        Ghost
    }

    internal class FluentButton : Control
    {
        private readonly FluentTheme _theme;
        private readonly FluentButtonKind _kind;
        private readonly float _radius;
        private bool _hover;
        private bool _pressed;

        public FluentButton(FluentTheme theme, FluentButtonKind kind, float radius)
        {
            _theme = theme;
            _kind = kind;
            _radius = radius;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
            Cursor = Cursors.Hand;
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            _hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            _hover = false;
            _pressed = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                _pressed = true;
                Focus();
                Invalidate();
            }
            base.OnMouseDown(e);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            if (_pressed)
            {
                _pressed = false;
                Invalidate();
            }
            base.OnMouseUp(e);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter)
            {
                OnClick(EventArgs.Empty);
                e.Handled = true;
            }
            base.OnKeyDown(e);
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Color parentBg = Parent != null ? Parent.BackColor : _theme.WindowBg;
            using (SolidBrush bg = new SolidBrush(parentBg))
            {
                e.Graphics.FillRectangle(bg, ClientRectangle);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            Color fillColor;
            Color borderColor = Color.Transparent;
            Color textColor;

            if (_kind == FluentButtonKind.Primary)
            {
                fillColor = _pressed ? _theme.AccentPressed : (_hover ? _theme.AccentHover : _theme.Accent);
                textColor = _theme.AccentText;
            }
            else if (_kind == FluentButtonKind.Secondary)
            {
                fillColor = _pressed ? _theme.SubtlePressed : (_hover ? _theme.SubtleHover : _theme.SubtleBg);
                borderColor = _theme.SubtleBorder;
                textColor = _theme.TextPrimary;
            }
            else
            {
                fillColor = _pressed ? _theme.SubtlePressed : (_hover ? _theme.SubtleHover : Color.Transparent);
                textColor = _theme.TextSecondary;
            }

            if (!Enabled)
            {
                textColor = _theme.TextMuted;
            }

            RectangleF rect = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (GraphicsPath path = FluentTheme.CreateRoundedRect(rect, _radius))
            {
                if (fillColor != Color.Transparent)
                {
                    using (SolidBrush b = new SolidBrush(fillColor))
                    {
                        e.Graphics.FillPath(b, path);
                    }
                }
                if (borderColor != Color.Transparent)
                {
                    using (Pen p = new Pen(borderColor, 1f))
                    {
                        e.Graphics.DrawPath(p, path);
                    }
                }
            }

            TextRenderer.DrawText(
                e.Graphics,
                Text,
                Font,
                ClientRectangle,
                textColor,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }
    }

    internal class FluentToggleSwitch : Control
    {
        private readonly FluentTheme _theme;
        private bool _checked;
        private bool _hover;

        public event EventHandler CheckedChanged;

        public bool Checked
        {
            get { return _checked; }
            set
            {
                if (_checked != value)
                {
                    _checked = value;
                    Invalidate();
                    EventHandler handler = CheckedChanged;
                    if (handler != null)
                    {
                        handler(this, EventArgs.Empty);
                    }
                }
            }
        }

        public FluentToggleSwitch(FluentTheme theme)
        {
            _theme = theme;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
            Cursor = Cursors.Hand;
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            _hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            _hover = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnClick(EventArgs e)
        {
            if (Enabled)
            {
                Checked = !Checked;
            }
            base.OnClick(e);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (Enabled && (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter))
            {
                Checked = !Checked;
                e.Handled = true;
            }
            base.OnKeyDown(e);
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Color parentBg = Parent != null ? Parent.BackColor : _theme.CardBg;
            using (SolidBrush bg = new SolidBrush(parentBg))
            {
                e.Graphics.FillRectangle(bg, ClientRectangle);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            float h = Height - 2f;
            float w = Width - 2f;
            float radius = h / 2f;
            RectangleF track = new RectangleF(1f, 1f, w, h);

            using (GraphicsPath path = FluentTheme.CreateRoundedRect(track, radius))
            {
                if (_checked)
                {
                    Color fill = Enabled ? (_hover ? _theme.AccentHover : _theme.Accent) : _theme.SubtleBorder;
                    using (SolidBrush b = new SolidBrush(fill))
                    {
                        e.Graphics.FillPath(b, path);
                    }
                }
                else
                {
                    Color bg = _hover && Enabled ? _theme.SubtleHover : _theme.ToggleOffBg;
                    using (SolidBrush b = new SolidBrush(bg))
                    using (Pen p = new Pen(Enabled ? _theme.ToggleOffBorder : _theme.SubtleBorder, 1.25f))
                    {
                        e.Graphics.FillPath(b, path);
                        e.Graphics.DrawPath(p, path);
                    }
                }
            }

            float knobSize = h - 7f;
            if (knobSize < 6f) knobSize = 6f;
            float pad = (h - knobSize) / 2f;
            float knobX = _checked ? (track.Right - pad - knobSize) : (track.X + pad);
            float knobY = track.Y + pad;

            Color knobColor = _checked ? _theme.AccentText : (Enabled ? _theme.ToggleOffKnob : _theme.TextMuted);
            using (SolidBrush kb = new SolidBrush(knobColor))
            {
                e.Graphics.FillEllipse(kb, knobX, knobY, knobSize, knobSize);
            }
        }
    }

    internal class FluentSegmentedControl : Control
    {
        private readonly FluentTheme _theme;
        private readonly string[] _labels;
        private readonly string[] _values;
        private readonly float _radius;
        private int _selectedIndex;
        private int _hoverIndex = -1;

        public event EventHandler SelectedIndexChanged;

        public int SelectedIndex
        {
            get { return _selectedIndex; }
            set
            {
                if (value >= 0 && value < _labels.Length && _selectedIndex != value)
                {
                    _selectedIndex = value;
                    Invalidate();
                    EventHandler handler = SelectedIndexChanged;
                    if (handler != null)
                    {
                        handler(this, EventArgs.Empty);
                    }
                }
            }
        }

        public string SelectedValue
        {
            get { return _values[_selectedIndex]; }
            set
            {
                for (int i = 0; i < _values.Length; i++)
                {
                    if (string.Equals(_values[i], value ?? "", StringComparison.OrdinalIgnoreCase))
                    {
                        SelectedIndex = i;
                        return;
                    }
                }
                SelectedIndex = 0;
            }
        }

        public FluentSegmentedControl(FluentTheme theme, string[] labels, string[] values, float radius)
        {
            _theme = theme;
            _labels = labels;
            _values = values;
            _radius = radius;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
            Cursor = Cursors.Hand;
        }

        private int HitTestIndex(int x)
        {
            if (_labels.Length == 0 || Width <= 0) return -1;
            int idx = (int)((long)x * _labels.Length / Width);
            if (idx < 0) idx = 0;
            if (idx >= _labels.Length) idx = _labels.Length - 1;
            return idx;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            int idx = HitTestIndex(e.X);
            if (idx != _hoverIndex)
            {
                _hoverIndex = idx;
                Invalidate();
            }
            base.OnMouseMove(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            _hoverIndex = -1;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                int idx = HitTestIndex(e.X);
                if (idx >= 0)
                {
                    SelectedIndex = idx;
                }
            }
            base.OnMouseDown(e);
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Color parentBg = Parent != null ? Parent.BackColor : _theme.CardBg;
            using (SolidBrush bg = new SolidBrush(parentBg))
            {
                e.Graphics.FillRectangle(bg, ClientRectangle);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            RectangleF outer = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (GraphicsPath outerPath = FluentTheme.CreateRoundedRect(outer, _radius))
            using (SolidBrush track = new SolidBrush(_theme.SegmentedTrack))
            using (Pen border = new Pen(_theme.CardBorder, 1f))
            {
                e.Graphics.FillPath(track, outerPath);
                e.Graphics.DrawPath(border, outerPath);
            }

            float pad = 3f;
            float itemW = (Width - pad * 2f) / _labels.Length;
            float itemH = Height - pad * 2f;

            for (int i = 0; i < _labels.Length; i++)
            {
                RectangleF itemRect = new RectangleF(pad + i * itemW, pad, itemW, itemH);
                bool selected = (i == _selectedIndex);
                bool hovered = (i == _hoverIndex);

                if (selected)
                {
                    using (GraphicsPath p = FluentTheme.CreateRoundedRect(itemRect, Math.Max(3f, _radius - 2f)))
                    using (SolidBrush sb = new SolidBrush(_theme.SegmentedSelected))
                    using (Pen sp = new Pen(_theme.SubtleBorder, 1f))
                    {
                        e.Graphics.FillPath(sb, p);
                        e.Graphics.DrawPath(sp, p);
                    }
                }
                else if (hovered)
                {
                    using (GraphicsPath p = FluentTheme.CreateRoundedRect(itemRect, Math.Max(3f, _radius - 2f)))
                    using (SolidBrush hb = new SolidBrush(_theme.SubtleHover))
                    {
                        e.Graphics.FillPath(hb, p);
                    }
                }

                Rectangle textRect = new Rectangle((int)itemRect.X, (int)itemRect.Y, (int)itemRect.Width, (int)itemRect.Height);
                Color tc = selected ? _theme.Accent : _theme.TextSecondary;
                TextRenderer.DrawText(
                    e.Graphics,
                    _labels[i],
                    Font,
                    textRect,
                    tc,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
            }
        }
    }

    internal class FluentInputBox : Control
    {
        private readonly FluentTheme _theme;
        private readonly float _radius;
        private readonly TextBox _inner;
        private readonly FluentButton _btnEye;
        private bool _focused;
        private bool _passwordVisible;

        public TextBox InnerTextBox
        {
            get { return _inner; }
        }

        public override string Text
        {
            get { return _inner.Text; }
            set { _inner.Text = value ?? ""; }
        }

        public FluentInputBox(FluentTheme theme, Font font, float radius, bool isPassword)
        {
            _theme = theme;
            _radius = radius;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = theme.CardBg;

            _inner = new TextBox();
            _inner.BorderStyle = BorderStyle.None;
            _inner.Font = font;
            _inner.BackColor = theme.InputBg;
            _inner.ForeColor = theme.TextPrimary;
            if (isPassword)
            {
                _inner.UseSystemPasswordChar = true;
            }
            _inner.GotFocus += delegate { _focused = true; Invalidate(); };
            _inner.LostFocus += delegate { _focused = false; Invalidate(); };
            Controls.Add(_inner);

            if (isPassword)
            {
                _btnEye = new FluentButton(theme, FluentButtonKind.Ghost, 4f);
                _btnEye.Text = "显示";
                _btnEye.Font = new Font(font.FontFamily, Math.Max(7.5f, font.Size - 1f));
                _btnEye.BackColor = theme.InputBg;
                _btnEye.Click += delegate
                {
                    _passwordVisible = !_passwordVisible;
                    _inner.UseSystemPasswordChar = !_passwordVisible;
                    _btnEye.Text = _passwordVisible ? "隐藏" : "显示";
                    _inner.Focus();
                };
                Controls.Add(_btnEye);
            }
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            int padX = Math.Max(8, Height / 3);
            int rightReserve = 0;
            if (_btnEye != null)
            {
                int eyeW = Math.Max(38, (int)(Height * 1.4f));
                int eyeH = Math.Max(18, Height - 8);
                _btnEye.SetBounds(Width - eyeW - 4, (Height - eyeH) / 2, eyeW, eyeH);
                rightReserve = eyeW + 6;
            }
            int textH = _inner.PreferredHeight;
            int textY = Math.Max(3, (Height - textH) / 2);
            _inner.SetBounds(padX, textY, Math.Max(20, Width - padX * 2 - rightReserve), textH);
        }

        protected override void OnClick(EventArgs e)
        {
            _inner.Focus();
            base.OnClick(e);
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Color parentBg = Parent != null ? Parent.BackColor : _theme.CardBg;
            using (SolidBrush bg = new SolidBrush(parentBg))
            {
                e.Graphics.FillRectangle(bg, ClientRectangle);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            RectangleF rect = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (GraphicsPath path = FluentTheme.CreateRoundedRect(rect, _radius))
            using (SolidBrush fill = new SolidBrush(_theme.InputBg))
            using (Pen border = new Pen(_focused ? _theme.InputFocusBorder : _theme.InputBorder, 1f))
            {
                e.Graphics.FillPath(fill, path);
                e.Graphics.DrawPath(border, path);
            }

            if (_focused)
            {
                using (Pen accentLine = new Pen(_theme.InputFocusBorder, 2f))
                {
                    e.Graphics.DrawLine(accentLine, _radius, Height - 1.5f, Width - _radius, Height - 1.5f);
                }
            }
        }
    }

    internal class HeroStatusCard : Panel
    {
        private readonly FluentTheme _theme;
        private readonly float _scale;
        private GuardSnapshot _snapshot;
        private Font _titleFont;
        private Font _subFont;
        private Font _badgeFont;

        public HeroStatusCard(FluentTheme theme, float scale, GuardSnapshot initial)
        {
            _theme = theme;
            _scale = scale;
            _snapshot = initial;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = theme.CardBg;
            _titleFont = new Font("Microsoft YaHei UI", 11.5f, FontStyle.Bold);
            _subFont = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular);
            _badgeFont = new Font("Microsoft YaHei UI", 8f, FontStyle.Regular);
        }

        public void SetSnapshot(GuardSnapshot snapshot)
        {
            _snapshot = snapshot;
            Invalidate();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_titleFont != null) _titleFont.Dispose();
                if (_subFont != null) _subFont.Dispose();
                if (_badgeFont != null) _badgeFont.Dispose();
            }
            base.Dispose(disposing);
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Color parentBg = Parent != null ? Parent.BackColor : _theme.WindowBg;
            using (SolidBrush bg = new SolidBrush(parentBg))
            {
                e.Graphics.FillRectangle(bg, ClientRectangle);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            float r = 8f * _scale;
            RectangleF rect = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (GraphicsPath path = FluentTheme.CreateRoundedRect(rect, r))
            using (SolidBrush fill = new SolidBrush(_theme.CardBg))
            using (Pen border = new Pen(_theme.CardBorder, 1f))
            {
                e.Graphics.FillPath(fill, path);
                e.Graphics.DrawPath(border, path);
            }

            Color dotColor;
            Color haloColor;
            string badgeText;
            switch (_snapshot.Kind)
            {
                case GuardStatusKind.Online:
                    dotColor = _theme.StatusOnline;
                    haloColor = _theme.StatusOnlineBg;
                    badgeText = "在线守护";
                    break;
                case GuardStatusKind.Error:
                    dotColor = _theme.StatusError;
                    haloColor = _theme.StatusErrorBg;
                    badgeText = "需要处理";
                    break;
                case GuardStatusKind.Paused:
                    dotColor = _theme.StatusPaused;
                    haloColor = _theme.StatusPausedBg;
                    badgeText = "静默待机";
                    break;
                default:
                    dotColor = _theme.StatusIdle;
                    haloColor = _theme.StatusIdleBg;
                    badgeText = "正在处理";
                    break;
            }

            float padX = 16f * _scale;
            float haloSize = 36f * _scale;
            float haloY = (Height - haloSize) / 2f;
            using (SolidBrush hb = new SolidBrush(haloColor))
            {
                e.Graphics.FillEllipse(hb, padX, haloY, haloSize, haloSize);
            }
            float dotSize = 12f * _scale;
            float dotX = padX + (haloSize - dotSize) / 2f;
            float dotY = haloY + (haloSize - dotSize) / 2f;
            using (SolidBrush db = new SolidBrush(dotColor))
            {
                e.Graphics.FillEllipse(db, dotX, dotY, dotSize, dotSize);
            }

            int badgeW = (int)(66f * _scale);
            int badgeH = (int)(22f * _scale);
            RectangleF badgeRect = new RectangleF(Width - padX - badgeW, (Height - badgeH) / 2f, badgeW, badgeH);
            using (GraphicsPath bp = FluentTheme.CreateRoundedRect(badgeRect, badgeH / 2f))
            using (SolidBrush bb = new SolidBrush(haloColor))
            {
                e.Graphics.FillPath(bb, bp);
            }
            TextRenderer.DrawText(
                e.Graphics,
                badgeText,
                _badgeFont,
                Rectangle.Round(badgeRect),
                dotColor,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);

            int textX = (int)(padX + haloSize + 12f * _scale);
            int textW = Math.Max(60, (int)badgeRect.X - textX - (int)(10f * _scale));
            int titleY = (int)(13f * _scale);
            int subY = (int)(39f * _scale);

            TextRenderer.DrawText(
                e.Graphics,
                _snapshot.Title,
                _titleFont,
                new Rectangle(textX, titleY, textW, (int)(24f * _scale)),
                _theme.TextPrimary,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

            TextRenderer.DrawText(
                e.Graphics,
                _snapshot.Subtitle,
                _subFont,
                new Rectangle(textX, subY, textW, (int)(20f * _scale)),
                _theme.TextSecondary,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    internal class FluentMenuColorTable : ProfessionalColorTable
    {
        private readonly FluentTheme _theme;

        public FluentMenuColorTable(FluentTheme theme)
        {
            _theme = theme;
        }

        public override Color ToolStripDropDownBackground { get { return _theme.CardBg; } }
        public override Color MenuBorder { get { return _theme.CardBorder; } }
        public override Color MenuItemBorder { get { return Color.Transparent; } }
        public override Color MenuItemSelected { get { return _theme.SubtleHover; } }
        public override Color ImageMarginGradientBegin { get { return _theme.CardBg; } }
        public override Color ImageMarginGradientMiddle { get { return _theme.CardBg; } }
        public override Color ImageMarginGradientEnd { get { return _theme.CardBg; } }
        public override Color SeparatorDark { get { return _theme.Divider; } }
        public override Color SeparatorLight { get { return _theme.Divider; } }
    }

    /// <summary>
    /// 按需创建、关闭即彻底销毁的现代化 Windows 11 主窗口。
    /// </summary>
    public class MainForm : Form
    {
        private readonly CampusGuardEngine _engine;
        private readonly FluentTheme _theme;
        private readonly float _scale;
        private readonly Font _fontBody;
        private readonly Font _fontSection;
        private readonly Font _fontMuted;
        private readonly Font _fontLog;

        private HeroStatusCard _heroCard;
        private FluentCard _accountCard;
        private FluentCard _policyCard;
        private FluentCard _logCard;

        private FluentInputBox _txtUsername;
        private FluentInputBox _txtPassword;
        private FluentSegmentedControl _segIsp;
        private FluentInputBox _txtAllowedSsids;
        private FluentButton _btnFillSsid;

        private FluentToggleSwitch _swQuiet;
        private Panel _quietDetailPanel;
        private FluentInputBox _txtQuietStart;
        private FluentInputBox _txtQuietEnd;
        private FluentToggleSwitch _swSkipFriSat;

        private FluentToggleSwitch _swAutoStart;
        private FluentInputBox _txtInterval;

        private FluentButton _btnSaveLogin;
        private FluentButton _btnSaveOnly;
        private FluentButton _btnLogout;
        private FluentButton _btnToggleLog;
        private TextBox _txtLog;
        private Label _lblProxyTip;

        private bool _logExpanded;
        private int _margin;
        private int _contentW;

        public MainForm(CampusGuardEngine engine, Icon appIcon)
        {
            _engine = engine;
            _theme = FluentTheme.CreateCurrent();

            using (Graphics g = CreateGraphics())
            {
                _scale = g.DpiX / 96f;
            }
            if (_scale < 1f) _scale = 1f;

            _fontBody = new Font("Microsoft YaHei UI", 9f, FontStyle.Regular);
            _fontSection = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Bold);
            _fontMuted = new Font("Microsoft YaHei UI", 8f, FontStyle.Regular);
            _fontLog = new Font("Consolas", 8.5f, FontStyle.Regular);

            Text = "铜陵学院校园网自动登录 v2.0";
            Icon = appIcon;
            AutoScaleMode = AutoScaleMode.None;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = _theme.WindowBg;
            ForeColor = _theme.TextPrimary;
            Font = _fontBody;
            DoubleBuffered = true;

            BuildUi();
            LoadConfigToUi(_engine.GetConfigSnapshot());
            LoadLogsToUi(_engine.GetLogSnapshot());
            RelayoutAll();

            _engine.StatusChanged += OnEngineStatusChanged;
            _engine.LogAdded += OnEngineLogAdded;
        }

        private int S(int px)
        {
            return (int)Math.Round(px * _scale);
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeMethods.ApplyWin11WindowStyle(Handle, _theme.IsDark, _theme.WindowBg);
        }

        private Label CreateLabel(string text, Font font, Color color)
        {
            Label lbl = new Label();
            lbl.Text = text;
            lbl.Font = font;
            lbl.ForeColor = color;
            lbl.BackColor = Color.Transparent;
            lbl.AutoSize = false;
            lbl.TextAlign = ContentAlignment.MiddleLeft;
            return lbl;
        }

        private void BuildUi()
        {
            _margin = S(16);
            _contentW = S(444);

            // 1. 顶部状态卡片
            _heroCard = new HeroStatusCard(_theme, _scale, _engine.GetStatusSnapshot());
            Controls.Add(_heroCard);

            // 2. 账号与出口卡片
            _accountCard = new FluentCard(_theme, 8f * _scale);
            int pad = S(14);
            int innerW = _contentW - pad * 2;
            int labelW = S(78);
            int inputX = pad + labelW;
            int inputW = innerW - labelW;
            int rowH = S(32);
            int y = S(12);

            Label lblAccSec = CreateLabel("账号与宽带出口", _fontSection, _theme.TextSecondary);
            lblAccSec.SetBounds(pad, y, innerW, S(20));
            _accountCard.Controls.Add(lblAccSec);
            y += S(28);

            Label lblUser = CreateLabel("学号 / 账号", _fontBody, _theme.TextPrimary);
            lblUser.SetBounds(pad, y, labelW, rowH);
            _accountCard.Controls.Add(lblUser);

            _txtUsername = new FluentInputBox(_theme, _fontBody, 5f * _scale, false);
            _txtUsername.SetBounds(inputX, y, inputW, rowH);
            _accountCard.Controls.Add(_txtUsername);
            y += rowH + S(10);

            Label lblPass = CreateLabel("登录密码", _fontBody, _theme.TextPrimary);
            lblPass.SetBounds(pad, y, labelW, rowH);
            _accountCard.Controls.Add(lblPass);

            _txtPassword = new FluentInputBox(_theme, _fontBody, 5f * _scale, true);
            _txtPassword.SetBounds(inputX, y, inputW, rowH);
            _accountCard.Controls.Add(_txtPassword);
            y += rowH + S(10);

            Label lblIsp = CreateLabel("宽带出口", _fontBody, _theme.TextPrimary);
            lblIsp.SetBounds(pad, y, labelW, rowH);
            _accountCard.Controls.Add(lblIsp);

            _segIsp = new FluentSegmentedControl(
                _theme,
                new string[] { "移动", "电信", "联通", "校网" },
                new string[] { "@cmcc", "@telecom", "@unicom", "" },
                6f * _scale);
            _segIsp.Font = _fontBody;
            _segIsp.SetBounds(inputX, y, inputW, rowH);
            _accountCard.Controls.Add(_segIsp);
            y += rowH + S(14);

            _accountCard.Size = new Size(_contentW, y);
            Controls.Add(_accountCard);

            // 3. 网络与守护策略卡片
            _policyCard = new FluentCard(_theme, 8f * _scale);
            y = S(12);

            Label lblPolicySec = CreateLabel("网络与守护策略", _fontSection, _theme.TextSecondary);
            lblPolicySec.SetBounds(pad, y, innerW, S(20));
            _policyCard.Controls.Add(lblPolicySec);
            y += S(28);

            Label lblSsid = CreateLabel("指定 Wi-Fi", _fontBody, _theme.TextPrimary);
            lblSsid.SetBounds(pad, y, labelW, rowH);
            _policyCard.Controls.Add(lblSsid);

            int fillBtnW = S(78);
            _txtAllowedSsids = new FluentInputBox(_theme, _fontBody, 5f * _scale, false);
            _txtAllowedSsids.SetBounds(inputX, y, inputW - fillBtnW - S(8), rowH);
            _policyCard.Controls.Add(_txtAllowedSsids);

            _btnFillSsid = new FluentButton(_theme, FluentButtonKind.Secondary, 5f * _scale);
            _btnFillSsid.Text = "填入当前";
            _btnFillSsid.Font = _fontBody;
            _btnFillSsid.SetBounds(inputX + inputW - fillBtnW, y, fillBtnW, rowH);
            _btnFillSsid.Click += OnFillSsidClick;
            _policyCard.Controls.Add(_btnFillSsid);
            y += rowH + S(4);

            Label lblSsidTip = CreateLabel("多个用逗号分隔；留空不限（兼容插网线）", _fontMuted, _theme.TextMuted);
            lblSsidTip.SetBounds(inputX, y, inputW, S(18));
            _policyCard.Controls.Add(lblSsidTip);
            y += S(26);

            // 夜间暂停总开关
            int swW = S(42);
            int swH = S(22);
            Label lblQuiet = CreateLabel("夜间暂停自动重连", _fontBody, _theme.TextPrimary);
            lblQuiet.SetBounds(pad, y, innerW - swW - S(10), S(24));
            _policyCard.Controls.Add(lblQuiet);

            _swQuiet = new FluentToggleSwitch(_theme);
            _swQuiet.SetBounds(pad + innerW - swW, y + S(1), swW, swH);
            _swQuiet.CheckedChanged += delegate { RelayoutAll(); };
            _policyCard.Controls.Add(_swQuiet);
            y += S(30);

            // 夜间暂停明细子面板（关闭时自动收起）
            _quietDetailPanel = new Panel();
            _quietDetailPanel.BackColor = _theme.CardBg;
            _quietDetailPanel.Location = new Point(pad, y);
            _quietDetailPanel.Size = new Size(innerW, S(68));

            Label lblRange = CreateLabel("暂停时段", _fontBody, _theme.TextSecondary);
            lblRange.SetBounds(0, 0, S(78), S(30));
            _quietDetailPanel.Controls.Add(lblRange);

            _txtQuietStart = new FluentInputBox(_theme, _fontBody, 5f * _scale, false);
            _txtQuietStart.SetBounds(S(78), 0, S(76), S(30));
            _txtQuietStart.InnerTextBox.TextAlign = HorizontalAlignment.Center;
            _txtQuietStart.InnerTextBox.LostFocus += delegate { _txtQuietStart.Text = ScheduleHelper.NormalizeHm(_txtQuietStart.Text, "22:30"); };
            _quietDetailPanel.Controls.Add(_txtQuietStart);

            Label lblTo = CreateLabel("至", _fontBody, _theme.TextSecondary);
            lblTo.TextAlign = ContentAlignment.MiddleCenter;
            lblTo.SetBounds(S(158), 0, S(24), S(30));
            _quietDetailPanel.Controls.Add(lblTo);

            _txtQuietEnd = new FluentInputBox(_theme, _fontBody, 5f * _scale, false);
            _txtQuietEnd.SetBounds(S(186), 0, S(76), S(30));
            _txtQuietEnd.InnerTextBox.TextAlign = HorizontalAlignment.Center;
            _txtQuietEnd.InnerTextBox.LostFocus += delegate { _txtQuietEnd.Text = ScheduleHelper.NormalizeHm(_txtQuietEnd.Text, "06:00"); };
            _quietDetailPanel.Controls.Add(_txtQuietEnd);

            Label lblFriSat = CreateLabel("周五、周六晚不暂停（不断网日照常守护）", _fontMuted, _theme.TextSecondary);
            lblFriSat.SetBounds(0, S(38), innerW - swW - S(10), S(24));
            _quietDetailPanel.Controls.Add(lblFriSat);

            _swSkipFriSat = new FluentToggleSwitch(_theme);
            _swSkipFriSat.SetBounds(innerW - swW, S(39), swW, swH);
            _quietDetailPanel.Controls.Add(_swSkipFriSat);

            _policyCard.Controls.Add(_quietDetailPanel);

            // 开机自启 + 巡检间隔（动态定位在 RelayoutAll 中完成）
            Label lblAuto = CreateLabel("开机静默自启（缩进托盘、零窗口渲染）", _fontBody, _theme.TextPrimary);
            lblAuto.Name = "lblAuto";
            _policyCard.Controls.Add(lblAuto);

            _swAutoStart = new FluentToggleSwitch(_theme);
            _policyCard.Controls.Add(_swAutoStart);

            Label lblInt = CreateLabel("后台巡检间隔", _fontBody, _theme.TextPrimary);
            lblInt.Name = "lblInt";
            _policyCard.Controls.Add(lblInt);

            _txtInterval = new FluentInputBox(_theme, _fontBody, 5f * _scale, false);
            _txtInterval.InnerTextBox.TextAlign = HorizontalAlignment.Center;
            _policyCard.Controls.Add(_txtInterval);

            Label lblSec = CreateLabel("秒", _fontBody, _theme.TextSecondary);
            lblSec.Name = "lblSec";
            _policyCard.Controls.Add(lblSec);

            Controls.Add(_policyCard);

            // 4. 底部主次操作栏
            _btnSaveLogin = new FluentButton(_theme, FluentButtonKind.Primary, 6f * _scale);
            _btnSaveLogin.Text = "保存并登录";
            _btnSaveLogin.Font = _fontBody;
            _btnSaveLogin.Click += OnSaveAndLoginClick;
            Controls.Add(_btnSaveLogin);

            _btnSaveOnly = new FluentButton(_theme, FluentButtonKind.Secondary, 6f * _scale);
            _btnSaveOnly.Text = "仅保存";
            _btnSaveOnly.Font = _fontBody;
            _btnSaveOnly.Click += OnSaveOnlyClick;
            Controls.Add(_btnSaveOnly);

            _btnLogout = new FluentButton(_theme, FluentButtonKind.Secondary, 6f * _scale);
            _btnLogout.Text = "注销";
            _btnLogout.Font = _fontBody;
            _btnLogout.Click += delegate { _engine.TriggerLogout(); };
            Controls.Add(_btnLogout);

            _btnToggleLog = new FluentButton(_theme, FluentButtonKind.Ghost, 6f * _scale);
            _btnToggleLog.Text = "运行日志 ▾";
            _btnToggleLog.Font = _fontBody;
            _btnToggleLog.Click += delegate
            {
                _logExpanded = !_logExpanded;
                _btnToggleLog.Text = _logExpanded ? "收起日志 ▴" : "运行日志 ▾";
                RelayoutAll();
                if (_logExpanded)
                {
                    ScrollLogToEnd();
                }
            };
            Controls.Add(_btnToggleLog);

            // 5. 可折叠运行日志卡片
            _logCard = new FluentCard(_theme, 8f * _scale);
            _txtLog = new TextBox();
            _txtLog.Multiline = true;
            _txtLog.ReadOnly = true;
            _txtLog.BorderStyle = BorderStyle.None;
            _txtLog.ScrollBars = ScrollBars.Vertical;
            _txtLog.Font = _fontLog;
            _txtLog.BackColor = _theme.LogBg;
            _txtLog.ForeColor = _theme.TextSecondary;
            _logCard.Controls.Add(_txtLog);

            _lblProxyTip = CreateLabel("提示：若开启 Clash / Mihomo TUN，请排除 10.102.2.2/32", _fontMuted, _theme.TextMuted);
            _logCard.Controls.Add(_lblProxyTip);
            Controls.Add(_logCard);
        }

        private void RelayoutAll()
        {
            SuspendLayout();

            int pad = S(14);
            int innerW = _contentW - pad * 2;
            int swW = S(42);
            int swH = S(22);

            int y = _margin;
            _heroCard.SetBounds(_margin, y, _contentW, S(72));
            y += _heroCard.Height + S(12);

            _accountCard.Location = new Point(_margin, y);
            y += _accountCard.Height + S(12);

            // 策略卡片内部动态高度
            int py = _quietDetailPanel.Top;
            _quietDetailPanel.Visible = _swQuiet.Checked;
            if (_swQuiet.Checked)
            {
                py += _quietDetailPanel.Height + S(6);
            }
            else
            {
                py += S(4);
            }

            Control lblAuto = _policyCard.Controls["lblAuto"];
            lblAuto.SetBounds(pad, py, innerW - swW - S(10), S(24));
            _swAutoStart.SetBounds(pad + innerW - swW, py + S(1), swW, swH);
            py += S(34);

            Control lblInt = _policyCard.Controls["lblInt"];
            Control lblSec = _policyCard.Controls["lblSec"];
            int intBoxW = S(64);
            int secW = S(22);
            lblInt.SetBounds(pad, py, innerW - intBoxW - secW - S(12), S(28));
            _txtInterval.SetBounds(pad + innerW - intBoxW - secW - S(4), py, intBoxW, S(28));
            lblSec.SetBounds(pad + innerW - secW, py, secW, S(28));
            py += S(40);

            _policyCard.SetBounds(_margin, y, _contentW, py);
            y += _policyCard.Height + S(14);

            // 操作按钮栏
            int btnH = S(34);
            int gap = S(8);
            int wLogin = S(126);
            int wSave = S(78);
            int wLogout = S(68);
            int wLog = _contentW - wLogin - wSave - wLogout - gap * 3;
            _btnSaveLogin.SetBounds(_margin, y, wLogin, btnH);
            _btnSaveOnly.SetBounds(_margin + wLogin + gap, y, wSave, btnH);
            _btnLogout.SetBounds(_margin + wLogin + wSave + gap * 2, y, wLogout, btnH);
            _btnToggleLog.SetBounds(_margin + wLogin + wSave + wLogout + gap * 3, y, wLog, btnH);
            y += btnH + S(12);

            // 折叠日志区
            _logCard.Visible = _logExpanded;
            if (_logExpanded)
            {
                int logCardH = S(158);
                _logCard.SetBounds(_margin, y, _contentW, logCardH);
                _txtLog.SetBounds(S(10), S(10), _contentW - S(20), logCardH - S(36));
                _lblProxyTip.SetBounds(S(10), logCardH - S(24), _contentW - S(20), S(18));
                y += logCardH + S(12);
            }
            else
            {
                y += S(4);
            }

            ClientSize = new Size(_contentW + _margin * 2, y);
            ResumeLayout(true);
        }

        private void LoadConfigToUi(AppConfig cfg)
        {
            _txtUsername.Text = cfg.Username;
            _txtPassword.Text = cfg.GetPlainPassword();
            _segIsp.SelectedValue = cfg.IspSuffix;
            _txtAllowedSsids.Text = cfg.AllowedSsids;
            _swQuiet.Checked = cfg.QuietHoursEnabled;
            _txtQuietStart.Text = ScheduleHelper.NormalizeHm(cfg.QuietStart, "22:30");
            _txtQuietEnd.Text = ScheduleHelper.NormalizeHm(cfg.QuietEnd, "06:00");
            _swSkipFriSat.Checked = cfg.SkipQuietOnFriSat;
            _swAutoStart.Checked = cfg.AutoStart;
            _txtInterval.Text = cfg.CheckIntervalSeconds.ToString(CultureInfo.InvariantCulture);
        }

        private void LoadLogsToUi(string[] lines)
        {
            _txtLog.Lines = lines;
            ScrollLogToEnd();
        }

        private void ScrollLogToEnd()
        {
            if (_txtLog.IsDisposed) return;
            _txtLog.SelectionStart = _txtLog.TextLength;
            _txtLog.ScrollToCaret();
        }

        private bool SaveUiToEngine(out string errMsg)
        {
            errMsg = "";
            AppConfig cfg = _engine.GetConfigSnapshot();
            cfg.Username = _txtUsername.Text.Trim();
            cfg.SetPlainPassword(_txtPassword.Text);
            cfg.IspSuffix = _segIsp.SelectedValue;
            cfg.AllowedSsids = _txtAllowedSsids.Text.Trim();
            cfg.QuietHoursEnabled = _swQuiet.Checked;
            cfg.QuietStart = ScheduleHelper.NormalizeHm(_txtQuietStart.Text, "22:30");
            cfg.QuietEnd = ScheduleHelper.NormalizeHm(_txtQuietEnd.Text, "06:00");
            _txtQuietStart.Text = cfg.QuietStart;
            _txtQuietEnd.Text = cfg.QuietEnd;
            cfg.SkipQuietOnFriSat = _swSkipFriSat.Checked;
            cfg.AutoStart = _swAutoStart.Checked;

            int interval;
            if (!int.TryParse(_txtInterval.Text.Trim(), out interval))
            {
                interval = 60;
            }
            if (interval < 15) interval = 15;
            if (interval > 3600) interval = 3600;
            cfg.CheckIntervalSeconds = interval;
            _txtInterval.Text = interval.ToString(CultureInfo.InvariantCulture);

            return _engine.SaveConfig(cfg, out errMsg);
        }

        private void OnFillSsidClick(object sender, EventArgs e)
        {
            List<string> ssids = WifiHelper.GetCurrentSsids();
            if (ssids.Count == 0)
            {
                MessageBox.Show(this, "当前未检测到已连接的 Wi-Fi。\n请先连上学校无线校园网后再点此按钮，或手动输入 Wi-Fi 名称。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string currentJoined = string.Join(", ", ssids.ToArray());
            string existing = _txtAllowedSsids.Text.Trim();
            if (string.IsNullOrEmpty(existing))
            {
                _txtAllowedSsids.Text = currentJoined;
            }
            else
            {
                List<string> merged = new List<string>();
                string[] parts = existing.Split(new char[] { ',', '，', ';', '；' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < parts.Length; i++)
                {
                    string t = parts[i].Trim();
                    if (t.Length > 0) merged.Add(t);
                }
                for (int i = 0; i < ssids.Count; i++)
                {
                    bool dup = false;
                    for (int j = 0; j < merged.Count; j++)
                    {
                        if (string.Equals(merged[j], ssids[i], StringComparison.OrdinalIgnoreCase))
                        {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) merged.Add(ssids[i]);
                }
                _txtAllowedSsids.Text = string.Join(", ", merged.ToArray());
            }
            _engine.AddLog(string.Format("已读取当前 Wi-Fi：{0}", currentJoined));
        }

        private void OnSaveOnlyClick(object sender, EventArgs e)
        {
            string err;
            if (!SaveUiToEngine(out err))
            {
                MessageBox.Show(this, "保存设置失败：" + err, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            _engine.AddLog("设置已保存（密码已通过 Windows DPAPI 加密）。");
            _heroCard.SetSnapshot(new GuardSnapshot(GuardStatusKind.Idle, "设置已保存", "新配置已立即生效，后台按最新策略守护", "设置已保存"));
        }

        private void OnSaveAndLoginClick(object sender, EventArgs e)
        {
            string err;
            if (!SaveUiToEngine(out err))
            {
                MessageBox.Show(this, "保存设置失败：" + err, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            _engine.AddLog("设置已保存，正在手动触发登录...");
            _engine.TriggerManualLogin();
        }

        private void OnEngineStatusChanged(GuardSnapshot snapshot)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(new MethodInvoker(delegate
                {
                    if (!IsDisposed)
                    {
                        _heroCard.SetSnapshot(snapshot);
                    }
                }));
            }
            catch
            {
            }
        }

        private void OnEngineLogAdded(string line)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(new MethodInvoker(delegate
                {
                    if (IsDisposed) return;
                    List<string> lines = new List<string>(_txtLog.Lines);
                    lines.Add(line);
                    while (lines.Count > 120)
                    {
                        lines.RemoveAt(0);
                    }
                    _txtLog.Lines = lines.ToArray();
                    if (_logExpanded)
                    {
                        ScrollLogToEnd();
                    }
                }));
            }
            catch
            {
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _engine.StatusChanged -= OnEngineStatusChanged;
                _engine.LogAdded -= OnEngineLogAdded;
                if (_fontBody != null) _fontBody.Dispose();
                if (_fontSection != null) _fontSection.Dispose();
                if (_fontMuted != null) _fontMuted.Dispose();
                if (_fontLog != null) _fontLog.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// 零窗口托盘应用上下文：托盘常驻时无任何主窗口实例与渲染表面，仅在用户呼出时动态创建主窗口，关闭即销毁并回收内存。
    /// </summary>
    public class TrayAppContext : ApplicationContext
    {
        private readonly CampusGuardEngine _engine;
        private readonly EventWaitHandle _showEvent;
        private readonly Thread _wakeThread;
        private readonly SynchronizationContext _uiSyncContext;
        private volatile bool _exiting;

        private readonly Icon _iconOnline;
        private readonly Icon _iconIdle;
        private readonly Icon _iconPaused;
        private readonly Icon _iconError;
        private readonly NotifyIcon _trayIcon;
        private readonly ContextMenuStrip _trayMenu;
        private MainForm _mainForm;

        public TrayAppContext(bool startSilent, EventWaitHandle showEvent)
        {
            _showEvent = showEvent;
            _uiSyncContext = new WindowsFormsSynchronizationContext();
            SynchronizationContext.SetSynchronizationContext(_uiSyncContext);

            _iconOnline = CreateCircleIcon(Color.FromArgb(46, 160, 67));
            _iconIdle = CreateCircleIcon(Color.FromArgb(0, 103, 192));
            _iconPaused = CreateCircleIcon(Color.FromArgb(140, 149, 159));
            _iconError = CreateCircleIcon(Color.FromArgb(209, 52, 56));

            _engine = new CampusGuardEngine();
            _engine.StatusChanged += OnEngineStatusChanged;
            _engine.NeedCredentialsPrompt += OnNeedCredentialsPrompt;

            _trayMenu = BuildTrayMenu();
            _trayIcon = new NotifyIcon();
            _trayIcon.Icon = _iconIdle;
            _trayIcon.Text = "铜陵学院校园网 v2.0 - 初始化中";
            _trayIcon.ContextMenuStrip = _trayMenu;
            _trayIcon.Visible = true;
            _trayIcon.DoubleClick += delegate { ShowMainWindow(); };

            _wakeThread = new Thread(WatchWakeEvent);
            _wakeThread.IsBackground = true;
            _wakeThread.Start();

            _engine.Start();

            if (!startSilent)
            {
                ShowMainWindow();
            }
            else
            {
                NativeMethods.TrimWorkingSet();
            }
        }

        private ContextMenuStrip BuildTrayMenu()
        {
            FluentTheme theme = FluentTheme.CreateCurrent();
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Renderer = new ToolStripProfessionalRenderer(new FluentMenuColorTable(theme));
            menu.Font = new Font("Microsoft YaHei UI", 9f);
            menu.ForeColor = theme.TextPrimary;
            menu.BackColor = theme.CardBg;
            menu.ShowImageMargin = false;

            ToolStripMenuItem miOpen = new ToolStripMenuItem("打开主界面");
            miOpen.Click += delegate { ShowMainWindow(); };
            ToolStripMenuItem miLogin = new ToolStripMenuItem("立即登录");
            miLogin.Click += delegate { _engine.TriggerManualLogin(); };
            ToolStripMenuItem miLogout = new ToolStripMenuItem("注销校园网");
            miLogout.Click += delegate { _engine.TriggerLogout(); };
            ToolStripMenuItem miExit = new ToolStripMenuItem("退出程序");
            miExit.Click += delegate { ExitApp(); };

            menu.Items.Add(miOpen);
            menu.Items.Add(miLogin);
            menu.Items.Add(miLogout);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(miExit);
            return menu;
        }

        private static Icon CreateCircleIcon(Color fillColor)
        {
            using (Bitmap bmp = new Bitmap(16, 16))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using (Brush b = new SolidBrush(fillColor))
                {
                    g.FillEllipse(b, 1, 1, 14, 14);
                }
                using (Pen p = new Pen(Color.White, 1.5f))
                {
                    g.DrawEllipse(p, 1.5f, 1.5f, 13, 13);
                }
                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    using (Icon temp = Icon.FromHandle(hIcon))
                    {
                        return (Icon)temp.Clone();
                    }
                }
                finally
                {
                    NativeMethods.DestroyIcon(hIcon);
                }
            }
        }

        private void WatchWakeEvent()
        {
            while (!_exiting)
            {
                try
                {
                    if (_showEvent.WaitOne())
                    {
                        if (_exiting) break;
                        PostToUi(ShowMainWindow);
                    }
                }
                catch
                {
                    break;
                }
            }
        }

        private void PostToUi(Action action)
        {
            if (_exiting) return;
            try
            {
                _uiSyncContext.Post(delegate
                {
                    if (!_exiting)
                    {
                        action();
                    }
                }, null);
            }
            catch
            {
            }
        }

        private void OnEngineStatusChanged(GuardSnapshot snapshot)
        {
            PostToUi(delegate
            {
                if (_trayIcon == null) return;
                switch (snapshot.Kind)
                {
                    case GuardStatusKind.Online:
                        _trayIcon.Icon = _iconOnline;
                        break;
                    case GuardStatusKind.Error:
                        _trayIcon.Icon = _iconError;
                        break;
                    case GuardStatusKind.Paused:
                        _trayIcon.Icon = _iconPaused;
                        break;
                    default:
                        _trayIcon.Icon = _iconIdle;
                        break;
                }
                string tip = "铜陵学院校园网 - " + snapshot.TrayTip;
                if (tip.Length > 63) tip = tip.Substring(0, 63);
                _trayIcon.Text = tip;
            });
        }

        private void OnNeedCredentialsPrompt()
        {
            PostToUi(delegate
            {
                ShowMainWindow();
                MessageBox.Show(_mainForm, "请先填写学号和密码并点击「保存并登录」。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            });
        }

        private void ShowMainWindow()
        {
            if (_mainForm == null || _mainForm.IsDisposed)
            {
                _mainForm = new MainForm(_engine, _iconIdle);
                _mainForm.FormClosed += OnMainFormClosed;
                _mainForm.Show();
            }
            else
            {
                if (_mainForm.WindowState == FormWindowState.Minimized)
                {
                    _mainForm.WindowState = FormWindowState.Normal;
                }
                _mainForm.Activate();
                NativeMethods.SetForegroundWindow(_mainForm.Handle);
            }
        }

        private void OnMainFormClosed(object sender, FormClosedEventArgs e)
        {
            if (_mainForm != null)
            {
                _mainForm.FormClosed -= OnMainFormClosed;
                _mainForm.Dispose();
                _mainForm = null;
            }

            if (!_exiting)
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    Thread.Sleep(250);
                    if (!_exiting && _mainForm == null)
                    {
                        NativeMethods.TrimWorkingSet();
                    }
                });
            }
        }

        private void ExitApp()
        {
            if (_exiting) return;
            _exiting = true;
            try
            {
                _showEvent.Set();
            }
            catch
            {
            }

            if (_mainForm != null && !_mainForm.IsDisposed)
            {
                _mainForm.FormClosed -= OnMainFormClosed;
                _mainForm.Close();
                _mainForm.Dispose();
                _mainForm = null;
            }

            _engine.StatusChanged -= OnEngineStatusChanged;
            _engine.NeedCredentialsPrompt -= OnNeedCredentialsPrompt;
            _engine.Dispose();

            if (_trayIcon != null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
            }
            if (_trayMenu != null) _trayMenu.Dispose();
            if (_iconOnline != null) _iconOnline.Dispose();
            if (_iconIdle != null) _iconIdle.Dispose();
            if (_iconPaused != null) _iconPaused.Dispose();
            if (_iconError != null) _iconError.Dispose();

            ExitThread();
        }
    }

    internal static class Program
    {
        private const string MutexName = "Local\\TLUAutoLogin_SingleInstance";
        private const string ShowEventName = "Local\\TLUAutoLogin_ShowEvent";

        [STAThread]
        private static void Main(string[] args)
        {
            NativeMethods.EnableHighDpi();

            bool createdNew;
            using (Mutex mutex = new Mutex(true, MutexName, out createdNew))
            using (EventWaitHandle showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName))
            {
                if (!createdNew)
                {
                    showEvent.Set();
                    return;
                }

                bool silent = false;
                if (args != null)
                {
                    for (int i = 0; i < args.Length; i++)
                    {
                        if (string.Equals(args[i], "--silent", StringComparison.OrdinalIgnoreCase))
                        {
                            silent = true;
                            break;
                        }
                    }
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new TrayAppContext(silent, showEvent));
            }
        }
    }
}
