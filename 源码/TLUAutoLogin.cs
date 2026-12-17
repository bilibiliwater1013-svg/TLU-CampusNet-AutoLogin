using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using System.Xml.Serialization;
using Microsoft.Win32;

namespace TLUAutoLogin
{
    public enum GatewayState
    {
        Online,
        Offline,
        Unreachable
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
            DateTime dt;
            if (DateTime.TryParseExact(hm.Trim(), new string[] { "H:mm", "HH:mm" }, CultureInfo.InvariantCulture, DateTimeStyles.None, out dt))
            {
                result = dt.TimeOfDay;
                return true;
            }
            return false;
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
                // 跨午夜时段，例如 22:30 ~ 06:00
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
                // 同一天时段，例如 13:00 ~ 14:00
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
                            // WLAN_CONNECTION_ATTRIBUTES 布局:
                            // 0: isState (4), 4: wlanConnectionMode (4), 8: strProfileName (wchar[256]=512),
                            // 520: uSSIDLength (4), 524: ucSSID (32 bytes)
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
            req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TLUAutoLogin/1.0";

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

    public class MainForm : Form
    {
        private class IspItem
        {
            public string DisplayName;
            public string Suffix;

            public IspItem(string displayName, string suffix)
            {
                DisplayName = displayName;
                Suffix = suffix;
            }

            public override string ToString()
            {
                return DisplayName;
            }
        }

        private AppConfig _config;
        private readonly bool _startSilent;
        private bool _allowExit;

        private TextBox _txtUsername;
        private TextBox _txtPassword;
        private ComboBox _cmbIsp;
        private TextBox _txtAllowedSsids;
        private Button _btnFillSsid;
        private CheckBox _chkQuietEnabled;
        private DateTimePicker _dtpQuietStart;
        private DateTimePicker _dtpQuietEnd;
        private CheckBox _chkSkipFriSat;
        private CheckBox _chkAutoStart;
        private NumericUpDown _numInterval;
        private Button _btnSaveAndLogin;
        private Button _btnSaveOnly;
        private Button _btnLogout;
        private Label _lblStatus;
        private TextBox _txtLog;

        private NotifyIcon _trayIcon;
        private Icon _iconOnline;
        private Icon _iconIdle;
        private Icon _iconPaused;

        private System.Windows.Forms.Timer _pollTimer;
        private System.Windows.Forms.Timer _networkDebounceTimer;
        private int _isChecking;
        private int _credentialFailCount;
        private string _lastAutoKey = "";

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        private static extern bool DestroyIcon(IntPtr handle);

        public MainForm(bool startSilent)
        {
            _startSilent = startSilent;
            _config = AppConfig.Load();
            InitializeIcons();
            InitializeUi();
            LoadConfigToUi();
            InitTimersAndNetworkHooks();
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
                    DestroyIcon(hIcon);
                }
            }
        }

        private void InitializeIcons()
        {
            _iconOnline = CreateCircleIcon(Color.FromArgb(46, 160, 67));
            _iconIdle = CreateCircleIcon(Color.FromArgb(31, 111, 235));
            _iconPaused = CreateCircleIcon(Color.FromArgb(140, 149, 159));
        }

        private void InitializeUi()
        {
            Text = "铜陵学院校园网自动登录";
            Font = new Font("Microsoft YaHei UI", 9F);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(440, 505);
            Icon = _iconIdle;

            int labelX = 18;
            int inputX = 112;
            int inputW = 308;
            int y = 18;

            Label lblUser = new Label();
            lblUser.Text = "学号 / 账号：";
            lblUser.Location = new Point(labelX, y + 4);
            lblUser.Size = new Size(92, 20);
            Controls.Add(lblUser);

            _txtUsername = new TextBox();
            _txtUsername.Location = new Point(inputX, y);
            _txtUsername.Size = new Size(inputW, 24);
            Controls.Add(_txtUsername);
            y += 34;

            Label lblPass = new Label();
            lblPass.Text = "登录密码：";
            lblPass.Location = new Point(labelX, y + 4);
            lblPass.Size = new Size(92, 20);
            Controls.Add(lblPass);

            _txtPassword = new TextBox();
            _txtPassword.Location = new Point(inputX, y);
            _txtPassword.Size = new Size(inputW, 24);
            _txtPassword.UseSystemPasswordChar = true;
            Controls.Add(_txtPassword);
            y += 34;

            Label lblIsp = new Label();
            lblIsp.Text = "宽带出口：";
            lblIsp.Location = new Point(labelX, y + 4);
            lblIsp.Size = new Size(92, 20);
            Controls.Add(lblIsp);

            _cmbIsp = new ComboBox();
            _cmbIsp.Location = new Point(inputX, y);
            _cmbIsp.Size = new Size(inputW, 24);
            _cmbIsp.DropDownStyle = ComboBoxStyle.DropDownList;
            _cmbIsp.Items.Add(new IspItem("移动出口 (@cmcc)", "@cmcc"));
            _cmbIsp.Items.Add(new IspItem("电信出口 (@telecom)", "@telecom"));
            _cmbIsp.Items.Add(new IspItem("联通出口 (@unicom)", "@unicom"));
            _cmbIsp.Items.Add(new IspItem("校网出口 (无后缀)", ""));
            Controls.Add(_cmbIsp);
            y += 36;

            Label lblSsid = new Label();
            lblSsid.Text = "指定 Wi-Fi：";
            lblSsid.Location = new Point(labelX, y + 4);
            lblSsid.Size = new Size(92, 20);
            Controls.Add(lblSsid);

            _txtAllowedSsids = new TextBox();
            _txtAllowedSsids.Location = new Point(inputX, y);
            _txtAllowedSsids.Size = new Size(216, 24);
            Controls.Add(_txtAllowedSsids);

            _btnFillSsid = new Button();
            _btnFillSsid.Text = "填入当前";
            _btnFillSsid.Location = new Point(334, y - 1);
            _btnFillSsid.Size = new Size(86, 26);
            _btnFillSsid.Click += OnFillSsidClick;
            Controls.Add(_btnFillSsid);
            y += 26;

            Label lblSsidTip = new Label();
            lblSsidTip.Text = "多个用英文逗号隔开；留空表示不限（兼容插网线）";
            lblSsidTip.ForeColor = Color.DimGray;
            lblSsidTip.Location = new Point(inputX, y);
            lblSsidTip.Size = new Size(310, 18);
            Controls.Add(lblSsidTip);
            y += 28;

            _chkQuietEnabled = new CheckBox();
            _chkQuietEnabled.Text = "夜间暂停自动重连：";
            _chkQuietEnabled.Location = new Point(labelX, y + 2);
            _chkQuietEnabled.Size = new Size(148, 22);
            _chkQuietEnabled.CheckedChanged += OnQuietToggleChanged;
            Controls.Add(_chkQuietEnabled);

            _dtpQuietStart = new DateTimePicker();
            _dtpQuietStart.Format = DateTimePickerFormat.Custom;
            _dtpQuietStart.CustomFormat = "HH:mm";
            _dtpQuietStart.ShowUpDown = true;
            _dtpQuietStart.Location = new Point(170, y);
            _dtpQuietStart.Size = new Size(68, 24);
            Controls.Add(_dtpQuietStart);

            Label lblTo = new Label();
            lblTo.Text = "至";
            lblTo.Location = new Point(244, y + 4);
            lblTo.Size = new Size(20, 20);
            Controls.Add(lblTo);

            _dtpQuietEnd = new DateTimePicker();
            _dtpQuietEnd.Format = DateTimePickerFormat.Custom;
            _dtpQuietEnd.CustomFormat = "HH:mm";
            _dtpQuietEnd.ShowUpDown = true;
            _dtpQuietEnd.Location = new Point(268, y);
            _dtpQuietEnd.Size = new Size(68, 24);
            Controls.Add(_dtpQuietEnd);
            y += 28;

            _chkSkipFriSat = new CheckBox();
            _chkSkipFriSat.Text = "周五、周六晚不暂停（不断网日继续保持守护）";
            _chkSkipFriSat.Location = new Point(36, y);
            _chkSkipFriSat.Size = new Size(360, 22);
            Controls.Add(_chkSkipFriSat);
            y += 32;

            _chkAutoStart = new CheckBox();
            _chkAutoStart.Text = "开机静默自启（缩进托盘）";
            _chkAutoStart.Location = new Point(labelX, y + 2);
            _chkAutoStart.Size = new Size(205, 22);
            Controls.Add(_chkAutoStart);

            Label lblInterval = new Label();
            lblInterval.Text = "巡检间隔(秒)：";
            lblInterval.Location = new Point(242, y + 4);
            lblInterval.Size = new Size(96, 20);
            Controls.Add(lblInterval);

            _numInterval = new NumericUpDown();
            _numInterval.Minimum = 15;
            _numInterval.Maximum = 3600;
            _numInterval.Value = 60;
            _numInterval.Location = new Point(342, y);
            _numInterval.Size = new Size(78, 24);
            Controls.Add(_numInterval);
            y += 38;

            _btnSaveAndLogin = new Button();
            _btnSaveAndLogin.Text = "保存并立即登录";
            _btnSaveAndLogin.Location = new Point(labelX, y);
            _btnSaveAndLogin.Size = new Size(146, 30);
            _btnSaveAndLogin.Click += OnSaveAndLoginClick;
            Controls.Add(_btnSaveAndLogin);

            _btnSaveOnly = new Button();
            _btnSaveOnly.Text = "仅保存设置";
            _btnSaveOnly.Location = new Point(174, y);
            _btnSaveOnly.Size = new Size(118, 30);
            _btnSaveOnly.Click += OnSaveOnlyClick;
            Controls.Add(_btnSaveOnly);

            _btnLogout = new Button();
            _btnLogout.Text = "注销校园网";
            _btnLogout.Location = new Point(302, y);
            _btnLogout.Size = new Size(118, 30);
            _btnLogout.Click += OnLogoutClick;
            Controls.Add(_btnLogout);
            y += 40;

            _lblStatus = new Label();
            _lblStatus.Text = "状态：等待初始化检测...";
            _lblStatus.ForeColor = Color.RoyalBlue;
            _lblStatus.Location = new Point(labelX, y);
            _lblStatus.Size = new Size(402, 22);
            Controls.Add(_lblStatus);
            y += 24;

            _txtLog = new TextBox();
            _txtLog.Multiline = true;
            _txtLog.ReadOnly = true;
            _txtLog.ScrollBars = ScrollBars.Vertical;
            _txtLog.BackColor = Color.White;
            _txtLog.Location = new Point(labelX, y);
            _txtLog.Size = new Size(402, 130);
            Controls.Add(_txtLog);
            y += 136;

            Label lblProxyTip = new Label();
            lblProxyTip.Text = "提示：若开启 Mihomo/Clash TUN，请在排除路由中放行 10.102.2.2/32";
            lblProxyTip.ForeColor = Color.DimGray;
            lblProxyTip.Location = new Point(labelX, y);
            lblProxyTip.Size = new Size(406, 20);
            Controls.Add(lblProxyTip);

            ContextMenuStrip menu = new ContextMenuStrip();
            ToolStripMenuItem miOpen = new ToolStripMenuItem("打开设置窗口");
            miOpen.Click += delegate { ShowWindowFromTray(); };
            ToolStripMenuItem miLogin = new ToolStripMenuItem("立即登录");
            miLogin.Click += delegate { TriggerManualLogin(); };
            ToolStripMenuItem miLogout = new ToolStripMenuItem("注销校园网");
            miLogout.Click += OnLogoutClick;
            ToolStripMenuItem miExit = new ToolStripMenuItem("退出程序");
            miExit.Click += delegate { ExitApplication(); };

            menu.Items.Add(miOpen);
            menu.Items.Add(miLogin);
            menu.Items.Add(miLogout);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(miExit);

            _trayIcon = new NotifyIcon();
            _trayIcon.Icon = _iconIdle;
            _trayIcon.Text = "铜陵学院校园网自动登录";
            _trayIcon.ContextMenuStrip = menu;
            _trayIcon.Visible = true;
            _trayIcon.DoubleClick += delegate { ShowWindowFromTray(); };
        }

        private void LoadConfigToUi()
        {
            _txtUsername.Text = _config.Username;
            _txtPassword.Text = _config.GetPlainPassword();

            int selectedIdx = 0;
            for (int i = 0; i < _cmbIsp.Items.Count; i++)
            {
                IspItem item = _cmbIsp.Items[i] as IspItem;
                if (item != null && string.Equals(item.Suffix, _config.IspSuffix, StringComparison.OrdinalIgnoreCase))
                {
                    selectedIdx = i;
                    break;
                }
            }
            _cmbIsp.SelectedIndex = selectedIdx;

            _txtAllowedSsids.Text = _config.AllowedSsids;
            _chkQuietEnabled.Checked = _config.QuietHoursEnabled;

            TimeSpan startTs;
            if (!ScheduleHelper.TryParseHm(_config.QuietStart, out startTs)) startTs = new TimeSpan(22, 30, 0);
            TimeSpan endTs;
            if (!ScheduleHelper.TryParseHm(_config.QuietEnd, out endTs)) endTs = new TimeSpan(6, 0, 0);

            _dtpQuietStart.Value = DateTime.Today.Add(startTs);
            _dtpQuietEnd.Value = DateTime.Today.Add(endTs);
            _chkSkipFriSat.Checked = _config.SkipQuietOnFriSat;
            _chkAutoStart.Checked = _config.AutoStart;
            _numInterval.Value = Math.Max(15, Math.Min(3600, _config.CheckIntervalSeconds));
            UpdateQuietControlsState();
        }

        private bool ReadUiToConfig(out string errMsg)
        {
            errMsg = "";
            string user = _txtUsername.Text.Trim();
            string pass = _txtPassword.Text;

            IspItem isp = _cmbIsp.SelectedItem as IspItem;
            string suffix = isp != null ? isp.Suffix : "@cmcc";

            _config.Username = user;
            _config.SetPlainPassword(pass);
            _config.IspSuffix = suffix;
            _config.AllowedSsids = _txtAllowedSsids.Text.Trim();
            _config.QuietHoursEnabled = _chkQuietEnabled.Checked;
            _config.QuietStart = _dtpQuietStart.Value.ToString("HH:mm", CultureInfo.InvariantCulture);
            _config.QuietEnd = _dtpQuietEnd.Value.ToString("HH:mm", CultureInfo.InvariantCulture);
            _config.SkipQuietOnFriSat = _chkSkipFriSat.Checked;
            _config.AutoStart = _chkAutoStart.Checked;
            _config.CheckIntervalSeconds = (int)_numInterval.Value;

            if (!_config.Save(out errMsg))
            {
                return false;
            }
            if (_pollTimer != null)
            {
                _pollTimer.Interval = _config.CheckIntervalSeconds * 1000;
            }
            _credentialFailCount = 0;
            _lastAutoKey = "";
            return true;
        }

        private void InitTimersAndNetworkHooks()
        {
            _pollTimer = new System.Windows.Forms.Timer();
            _pollTimer.Interval = _config.CheckIntervalSeconds * 1000;
            _pollTimer.Tick += delegate { RunAutoCheckAsync(); };
            _pollTimer.Start();

            _networkDebounceTimer = new System.Windows.Forms.Timer();
            _networkDebounceTimer.Interval = 3000;
            _networkDebounceTimer.Tick += delegate
            {
                _networkDebounceTimer.Stop();
                _lastAutoKey = "";
                RunAutoCheckAsync();
            };

            NetworkChange.NetworkAvailabilityChanged += OnNetworkChanged;
            NetworkChange.NetworkAddressChanged += OnNetworkChanged;

            if (!string.IsNullOrEmpty(_config.Username) && !string.IsNullOrEmpty(_config.GetPlainPassword()))
            {
                RunAutoCheckAsync();
            }
            else
            {
                SetStatus("请填写学号、密码并选择出口，保存后即可自动登录", Color.DimGray, _iconIdle, "未配置账号");
                AppendLog("首次使用：请填写学号和密码，点击“保存并立即登录”。");
            }
        }

        private void OnNetworkChanged(object sender, EventArgs e)
        {
            if (IsDisposed) return;
            try
            {
                BeginInvoke(new MethodInvoker(delegate
                {
                    if (_networkDebounceTimer != null)
                    {
                        _networkDebounceTimer.Stop();
                        _networkDebounceTimer.Start();
                    }
                }));
            }
            catch
            {
            }
        }

        protected override void SetVisibleCore(bool value)
        {
            if (_startSilent && !IsHandleCreated)
            {
                CreateHandle();
                value = false;
            }
            base.SetVisibleCore(value);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_allowExit && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                return;
            }
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                NetworkChange.NetworkAvailabilityChanged -= OnNetworkChanged;
                NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
                if (_pollTimer != null) _pollTimer.Dispose();
                if (_networkDebounceTimer != null) _networkDebounceTimer.Dispose();
                if (_trayIcon != null)
                {
                    _trayIcon.Visible = false;
                    _trayIcon.Dispose();
                }
                if (_iconOnline != null) _iconOnline.Dispose();
                if (_iconIdle != null) _iconIdle.Dispose();
                if (_iconPaused != null) _iconPaused.Dispose();
            }
            base.Dispose(disposing);
        }

        private void ShowWindowFromTray()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        private void ExitApplication()
        {
            _allowExit = true;
            Close();
            Application.Exit();
        }

        private void OnQuietToggleChanged(object sender, EventArgs e)
        {
            UpdateQuietControlsState();
        }

        private void UpdateQuietControlsState()
        {
            bool enabled = _chkQuietEnabled.Checked;
            _dtpQuietStart.Enabled = enabled;
            _dtpQuietEnd.Enabled = enabled;
            _chkSkipFriSat.Enabled = enabled;
        }

        private void OnFillSsidClick(object sender, EventArgs e)
        {
            List<string> ssids = WifiHelper.GetCurrentSsids();
            if (ssids.Count == 0)
            {
                MessageBox.Show("当前未检测到已连接的 Wi-Fi。\n请先连上学校无线校园网后再点此按钮，或直接手动输入 Wi-Fi 名称。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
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
            AppendLog(string.Format("已读取当前 Wi-Fi：{0}", currentJoined));
        }

        private void OnSaveOnlyClick(object sender, EventArgs e)
        {
            string err;
            if (!ReadUiToConfig(out err))
            {
                MessageBox.Show("保存设置失败：" + err, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            AppendLog("设置已保存（密码已通过 Windows DPAPI 加密）。");
            SetStatus("状态：设置已保存", Color.RoyalBlue, _iconIdle, "设置已保存");
        }

        private void OnSaveAndLoginClick(object sender, EventArgs e)
        {
            string err;
            if (!ReadUiToConfig(out err))
            {
                MessageBox.Show("保存设置失败：" + err, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            AppendLog("设置已保存，正在手动触发登录...");
            TriggerManualLogin();
        }

        private void TriggerManualLogin()
        {
            string user = _config.Username;
            string pass = _config.GetPlainPassword();
            string suffix = _config.IspSuffix;

            if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(pass))
            {
                ShowWindowFromTray();
                MessageBox.Show("请先填写账号和密码并保存。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            SetStatus("状态：正在登录校园网...", Color.RoyalBlue, _iconIdle, "正在登录...");
            ThreadPool.QueueUserWorkItem(delegate
            {
                _credentialFailCount = 0;
                _lastAutoKey = "";
                StatusResult sr = DrComClient.CheckStatus();
                if (sr.State == GatewayState.Online)
                {
                    string info = string.IsNullOrEmpty(sr.Uid) ? "校园网已在线，无需重复登录" : string.Format("校园网已在线（账号 {0}，IP {1}）", sr.Uid, sr.Ip);
                    RunOnUi(delegate
                    {
                        SetStatus("状态：" + info, Color.ForestGreen, _iconOnline, "校园网在线");
                        AppendLog(info);
                    });
                    return;
                }

                LoginResult lr = DrComClient.Login(user, pass, suffix);
                RunOnUi(delegate
                {
                    if (lr.Success)
                    {
                        SetStatus("状态：校园网在线", Color.ForestGreen, _iconOnline, "校园网在线");
                        AppendLog("手动登录成功！");
                    }
                    else
                    {
                        SetStatus("状态：" + lr.Message, Color.Firebrick, _iconIdle, "登录失败");
                        AppendLog("手动登录失败：" + lr.Message);
                        if (lr.IsUnreachable)
                        {
                            AppendLog("排查建议：1) 确认已连接铜陵学院校园网；2) 若开启 Mihomo/Clash TUN，请在排除路由中加入 10.102.2.2/32。");
                        }
                    }
                });
            });
        }

        private void OnLogoutClick(object sender, EventArgs e)
        {
            SetStatus("状态：正在注销校园网...", Color.RoyalBlue, _iconIdle, "正在注销...");
            ThreadPool.QueueUserWorkItem(delegate
            {
                LogoutResult res = DrComClient.Logout();
                RunOnUi(delegate
                {
                    if (res.Success)
                    {
                        SetStatus("状态：已注销校园网", Color.DimGray, _iconPaused, "已注销");
                        AppendLog(res.Message);
                    }
                    else
                    {
                        SetStatus("状态：" + res.Message, Color.Firebrick, _iconIdle, "注销未成功");
                        AppendLog(res.Message);
                    }
                });
            });
        }

        private void RunAutoCheckAsync()
        {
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
            AppConfig cfg = _config;
            string user = cfg.Username;
            string pass = cfg.GetPlainPassword();
            if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(pass))
            {
                return;
            }

            if (ScheduleHelper.IsInQuietHours(DateTime.Now, cfg.QuietHoursEnabled, cfg.QuietStart, cfg.QuietEnd, cfg.SkipQuietOnFriSat))
            {
                UpdateAutoState("quiet",
                    string.Format("状态：夜间暂停自动重连（{0}～{1}），手动仍可登录", cfg.QuietStart, cfg.QuietEnd),
                    Color.DimGray, _iconPaused, "夜间暂停自动重连",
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
                        string.Format("状态：非指定 Wi-Fi（当前：{0}），静默待机", curDesc),
                        Color.DimGray, _iconPaused, "非校园网 Wi-Fi，静默待机",
                        string.Format("当前网络（{0}）不在指定 Wi-Fi 白名单内，暂停自动重连。", curDesc));
                    return;
                }
            }

            if (_credentialFailCount >= 3)
            {
                UpdateAutoState("backoff",
                    "状态：账号/密码连续出错 3 次已暂停自动重试，请核对后点“保存并立即登录”",
                    Color.Firebrick, _iconIdle, "账号错误已暂停",
                    null);
                return;
            }

            StatusResult sr = DrComClient.CheckStatus();
            if (sr.State == GatewayState.Online)
            {
                _credentialFailCount = 0;
                string onlineText = string.IsNullOrEmpty(sr.Uid) ? "校园网在线" : string.Format("校园网在线（{0}）", sr.Uid);
                UpdateAutoState("online:" + sr.Uid,
                    "状态：" + onlineText,
                    Color.ForestGreen, _iconOnline, onlineText,
                    "检测到校园网在线，继续后台守护。");
                return;
            }

            if (sr.State == GatewayState.Unreachable)
            {
                UpdateAutoState("unreachable",
                    "状态：未检测到校园网网关（热点/外部网络或 TUN 拦截中），静默待机",
                    Color.DimGray, _iconPaused, "未检测到校园网网关",
                    "访问 10.102.2.2 无响应（可能当前使用手机热点/外部网络，或被 Mihomo TUN 接管），静默待机。");
                return;
            }

            // GatewayState.Offline -> 自动登录
            RunOnUi(delegate
            {
                SetStatus("状态：检测到掉线，正在自动登录...", Color.RoyalBlue, _iconIdle, "正在自动登录...");
                AppendLog("检测到校园网未登录，正在自动认证...");
            });

            LoginResult lr = DrComClient.Login(user, pass, cfg.IspSuffix);
            if (lr.Success)
            {
                _credentialFailCount = 0;
                UpdateAutoState("online:after_login",
                    "状态：自动登录成功，校园网在线",
                    Color.ForestGreen, _iconOnline, "校园网在线",
                    "自动登录成功！");
            }
            else
            {
                if (lr.IsCredentialOrAccountError)
                {
                    _credentialFailCount++;
                }
                string failMsg = lr.Message;
                if (_credentialFailCount >= 3)
                {
                    failMsg += "（已连续 3 次出错，自动重连已暂停）";
                }
                RunOnUi(delegate
                {
                    _lastAutoKey = "fail:" + failMsg;
                    SetStatus("状态：" + failMsg, Color.Firebrick, _iconIdle, "自动登录失败");
                    AppendLog("自动登录失败：" + failMsg);
                });
            }
        }

        private void UpdateAutoState(string stateKey, string statusText, Color color, Icon trayIcon, string trayTip, string logMessage)
        {
            RunOnUi(delegate
            {
                SetStatus(statusText, color, trayIcon, trayTip);
                if (!string.Equals(_lastAutoKey, stateKey, StringComparison.Ordinal))
                {
                    _lastAutoKey = stateKey;
                    if (!string.IsNullOrEmpty(logMessage))
                    {
                        AppendLog(logMessage);
                    }
                }
            });
        }

        private void RunOnUi(Action action)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(action);
            }
            catch
            {
            }
        }

        private void SetStatus(string statusText, Color color, Icon trayIcon, string trayText)
        {
            _lblStatus.Text = statusText;
            _lblStatus.ForeColor = color;
            if (_trayIcon != null)
            {
                _trayIcon.Icon = trayIcon;
                string fullTip = "铜陵学院校园网 - " + trayText;
                if (fullTip.Length > 63) fullTip = fullTip.Substring(0, 63);
                _trayIcon.Text = fullTip;
            }
        }

        private void AppendLog(string message)
        {
            string line = string.Format("[{0}] {1}", DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture), message);
            List<string> lines = new List<string>(_txtLog.Lines);
            lines.Add(line);
            while (lines.Count > 120)
            {
                lines.RemoveAt(0);
            }
            _txtLog.Lines = lines.ToArray();
            _txtLog.SelectionStart = _txtLog.TextLength;
            _txtLog.ScrollToCaret();
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            bool createdNew;
            using (Mutex mutex = new Mutex(true, "Local\\TLUAutoLogin_SingleInstance", out createdNew))
            {
                if (!createdNew)
                {
                    MessageBox.Show("铜陵学院校园网自动登录已在后台托盘运行，请点击右下角托盘图标打开。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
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
                Application.Run(new MainForm(silent));
            }
        }
    }
}
