using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using MelonLoader;

/*
 * KeyDumper —— Runtime extraction of AES keys and HTTP traffic from a
 * target application's network stack via MelonLoader + Harmony hooks.
 *
 * This is a generic protocol-analysis mod. It does NOT target any specific
 * game by name. The URL / hash filters below are configurable constants —
 * adjust them to match your own target application's protocol.
 *
 * Known runtime structure (confirmed via reverse-engineering of the target's
 * managed assembly):
 *   Net.Packet.Packet      : State prop (PacketState.Ready/Process), Query prop (NetQuery),
 *                            Client field (NetHttpClient), ProcImpl(), Obfuscator(string) static
 *   Net.VO.NetQuery<VOSerializer,VOSerializer> : Api prop, GetRequest()
 *   Net.NetHttpClient      : static Create() factory, ctor, State prop, GetResponse(),
 *                            _memoryStream field, isTrueDll field
 *   System.Net.HttpWebRequest is the underlying HTTP stack
 *
 * v4.0 fixes & enhancements:
 *   1) Fixed stack-overflow crash: v3 hooked HttpWebRequest property getters
 *      (Address/Headers/UserAgent...), and the HttpReqPrefix callback reflected
 *      the same properties -> getter -> prefix -> getter infinite recursion.
 *      v4 removes all property-getter hooks; HttpReqPrefix only reads the
 *      private _Uri field for the URL.
 *   2) Added NetHttpClient.Request(byte[],string,string) hook:
 *      directly captures the compressed+encrypted request body + userAgent +
 *      method, and attempts to decrypt it via CipherAES.Decrypt to inspect the
 *      plaintext / compression format (zlib 0x78 / raw deflate).
 *   3) Added NetHttpClient.AddHeader(string,string) / AddCookie hooks: captures
 *      complete request-header writes.
 *   4) CipherAES.Encrypt prefix dumps input (post-compression / pre-encryption)
 *      first 128 bytes for cross-validation of compression format.
 */

[assembly: MelonInfo(typeof(KeyDumperMod), "KeyDumper", "4.0.0", "punguin-32k")]

public class KeyDumperMod : MelonMod
{
    // ==================================================================
    //  CONFIGURATION — adjust these to match your target application
    // ==================================================================

    /// <summary>
    /// Output file path. Default: next to the game executable.
    /// Set to an absolute path if you prefer.
    /// </summary>
    private static readonly string OutPath = "key_dump.txt";

    /// <summary>
    /// URL substring filters — only HTTP requests whose URL contains at
    /// least one of these strings will be captured. Adjust to your target.
    /// </summary>
    private static readonly string[] UrlFilterPatterns =
    {
        "Servlet",
        "servlet"
    };

    /// <summary>
    /// Hash-input filter marker. The target's hash function computes
    /// MD5(apiName + MARKER + obfuscateParam). Set this to the marker
    /// string used by your target's protocol.
    /// </summary>
    private const string HashMarker = "GameTag";

    /// <summary>
    /// Additional substrings checked in the Obfuscator prefix filter.
    /// </summary>
    private static readonly string[] ObfuscatorFilterPatterns =
    {
        "Servlet",
        HashMarker,
        "http"
    };

    // ==================================================================

    private static bool _dumped = false;

    public override void OnApplicationStart()
    {
        try
        {
            try { File.WriteAllText(OutPath, ""); } catch { }

            // 1) Key dump (original)
            DumpTypeFields(FindCipher(), "Net.CipherAES (static @ OnApplicationStart)");
            DumpObfuscateAndVersion();

            // 2) Net assembly info & type list (v2)
            DumpNetAssemblyInfo();

            // 3) Harmony key/hash hooks (original, fixed null crash)
            PatchEncrypt();
            PatchHash();

            // 4) HTTP request capture (v2 enhanced: AddWithoutValidate / set_Item)
            PatchHttp();

            // 5) NetHttpClient create/ctor/Request/AddHeader capture (v3 rewrite)
            PatchNetHttpClientV3();

            // 6) Packet layer capture (v3 new)
            PatchPacket();

            // 7) OperationManager token/baseUri capture (v3 new)
            PatchOperationManager();
        }
        catch (Exception ex)
        {
            MelonLogger.Error("KeyDumper init error: " + ex);
        }
    }

    private static Type FindCipher()
    {
        Type fallback = null;
        foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
        {
            try
            {
                var t = asm.GetType("Net.CipherAES");
                if (t != null) return t;
                foreach (var ty in asm.GetTypes())
                {
                    if (ty.Name == "CipherAES")
                    {
                        if (fallback == null) fallback = ty;
                    }
                }
            }
            catch { }
        }
        return fallback;
    }

    // ------------------------------------------------------------------
    // v2: Net assembly & type listing
    // ------------------------------------------------------------------
    private static void DumpNetAssemblyInfo()
    {
        var sb = new StringBuilder();
        sb.AppendLine("===== Net assembly & type listing =====");
        foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
        {
            Type[] types;
            try { types = asm.GetTypes(); }
            catch { continue; }
            foreach (var ty in types)
            {
                if (ty == null) continue;
                string ns = ty.Namespace ?? "";
                string nm = ty.Name;
                if (ns == "Net" || ns.StartsWith("Net.") ||
                    nm == "NetHttpClient" || nm == "Packet" || nm == "NetQuery" ||
                    nm == "CipherAES" || nm == "OperationManager")
                {
                    sb.AppendLine($"  [{asm.GetName().Name}] {ty.FullName}");
                }
            }
        }
        WriteOut(sb.ToString());

        // Packet / NetQuery / NetHttpClient method signatures
        var packet = FindType("Packet", t => t.Namespace == "Net.Packet");
        if (packet != null) DumpTypeMethods(packet, "Net.Packet.Packet");
        var nq = FindType("NetQuery");
        if (nq != null) DumpTypeMethods(nq, "NetQuery");
        var nhc = FindType("NetHttpClient");
        if (nhc != null) DumpTypeMethods(nhc, "Net.NetHttpClient");
        else MelonLogger.Warning("[KeyDumper] NetHttpClient not found (may not be loaded yet)");
    }

    private static void DumpTypeMethods(Type t, string label)
    {
        var sb = new StringBuilder();
        sb.AppendLine("===== " + label + " method listing =====");
        foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic |
                                       BindingFlags.Instance | BindingFlags.Static))
        {
            if (m.IsSpecialName) continue;
            var ps = m.GetParameters();
            var sig = new StringBuilder();
            sig.Append("  " + (m.IsStatic ? "static " : "") + m.ReturnType.Name + " " + m.Name + "(");
            sig.Append(string.Join(", ", ps.Select(p => p.ParameterType.Name + " " + p.Name)));
            sig.Append(")");
            sb.AppendLine(sig.ToString());
        }
        WriteOut(sb.ToString());
    }

    private static string FormatVal(object v)
    {
        if (v == null) return "null";
        if (v is byte[] b) return "0x" + BitConverter.ToString(b);
        return v.ToString();
    }

    private static void DumpTypeFields(Type t, string label)
    {
        if (t == null) { MelonLogger.Warning("[KeyDumper] " + label + ": type not found"); return; }
        var sb = new StringBuilder();
        sb.AppendLine("===== " + label + " =====");
        foreach (var f in t.GetFields(BindingFlags.Public | BindingFlags.NonPublic |
                                       BindingFlags.Static | BindingFlags.Instance))
        {
            try { sb.AppendLine($"  {f.FieldType.Name} {f.Name} = {FormatVal(f.GetValue(null))}"); }
            catch (Exception ex) { sb.AppendLine($"  {f.Name} = <err {ex.Message}>"); }
        }
        WriteOut(sb.ToString());
    }

    private static void DumpObfuscateAndVersion()
    {
        var sb = new StringBuilder();
        sb.AppendLine("===== ObfuscateParam / version candidates in nearby types =====");
        foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
        {
            Type[] types;
            try { types = asm.GetTypes(); }
            catch { continue; }
            foreach (var t in types)
            {
                if (t == null || t.IsGenericTypeDefinition) continue;
                string n = t.Name;
                if (!(n.Contains("Cipher") || n.Contains("Encrypt") || n.Contains("Net") ||
                      n.Contains("Api") || n.Contains("Network")))
                    continue;
                foreach (var f in t.GetFields(BindingFlags.Public | BindingFlags.NonPublic |
                                              BindingFlags.Static | BindingFlags.Instance))
                {
                    string fn = f.Name;
                    if (fn.Contains("bfuscate") || fn.Contains("Obfuscate") ||
                        fn.Contains("Encoding") || fn.Contains("Version") || fn.Contains("Ver"))
                    {
                        try { sb.AppendLine($"  [{t.FullName}] {f.FieldType.Name} {f.Name} = {FormatVal(f.GetValue(null))}"); }
                        catch (Exception ex) { sb.AppendLine($"  [{t.FullName}] {f.Name} = <err {ex.Message}>"); }
                    }
                }
            }
        }
        WriteOut(sb.ToString());
    }

    private static Type FindType(string name, Func<Type, bool> pred = null)
    {
        foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
        {
            Type[] types;
            try { types = asm.GetTypes(); }
            catch { continue; }
            foreach (var ty in types)
            {
                if (ty.Name == name && (pred == null || pred(ty)))
                    return ty;
            }
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Harmony reflection helpers (v3: supports prefix + postfix)
    // ------------------------------------------------------------------
    private static Type FindHarmonyType()
    {
        return FindType("Harmony", c =>
            c.GetConstructors().Any(cc =>
                cc.GetParameters().Length == 1 &&
                cc.GetParameters()[0].ParameterType == typeof(string)));
    }

    private static object CreateHarmonyInstance(Type harmonyType, string id)
    {
        var ctor = harmonyType.GetConstructors()
            .First(cc => cc.GetParameters().Length == 1 &&
                         cc.GetParameters()[0].ParameterType == typeof(string));
        return ctor.Invoke(new object[] { id });
    }

    private static bool TryPatch(Type harmonyType, object harmony, MethodBase original,
                                 MethodInfo prefix = null, MethodInfo postfix = null)
    {
        try
        {
            var hmType = FindType("HarmonyMethod",
                c => c.GetConstructors().Any(cc =>
                    cc.GetParameters().Length >= 1 &&
                    cc.GetParameters()[0].ParameterType == typeof(MethodInfo)));
            if (hmType == null) return false;
            var hmCtor = hmType.GetConstructors()
                .FirstOrDefault(cc => cc.GetParameters().Length == 1 &&
                                      cc.GetParameters()[0].ParameterType == typeof(MethodInfo));
            if (hmCtor == null) return false;

            // Patch method: pick the overload with the most parameters
            // (prefix, postfix, transpiler, finalizer[, ilmanipulator])
            var patchM = harmonyType.GetMethods()
                .Where(mm => mm.Name == "Patch" && mm.GetParameters().Length >= 3)
                .OrderByDescending(mm => mm.GetParameters().Length)
                .FirstOrDefault();
            if (patchM == null) return false;

            var pinfo = patchM.GetParameters();
            var args = new object[pinfo.Length];
            args[0] = original;
            args[1] = prefix == null ? null : hmCtor.Invoke(new object[] { prefix });
            args[2] = postfix == null ? null : hmCtor.Invoke(new object[] { postfix });
            // remaining (transpiler/finalizer/ilmanipulator) = null
            patchM.Invoke(harmony, args);
            return true;
        }
        catch (Exception ex)
        {
            MelonLogger.Warning("[KeyDumper] patch " + original.Name + " failed: " + ex.Message);
            return false;
        }
    }

    private static void PatchEncrypt()
    {
        var t = FindCipher();
        if (t == null) return;
        var harmonyType = FindHarmonyType();
        if (harmonyType == null) return;
        var harmony = CreateHarmonyInstance(harmonyType, "KeyDumper.Runtime");
        var prefix = typeof(KeyDumperMod).GetMethod("EncryptPrefix",
            BindingFlags.Static | BindingFlags.NonPublic);
        int ok = 0;
        foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic |
                                        BindingFlags.Instance | BindingFlags.Static))
        {
            if (m.Name == "Encrypt" || m.Name == "Decrypt")
            {
                if (TryPatch(harmonyType, harmony, m, prefix)) ok++;
            }
        }
        MelonLogger.Msg("[KeyDumper] Hooked " + ok + " Net.CipherAES.Encrypt/Decrypt");
    }

    private static readonly HashSet<string> _seenHash = new HashSet<string>();

    private static void PatchHash()
    {
        var harmonyType = FindHarmonyType();
        if (harmonyType == null) return;
        var harmony = CreateHarmonyInstance(harmonyType, "KeyDumper.Hash");
        var prefix = typeof(KeyDumperMod).GetMethod("HashPrefix",
            BindingFlags.Static | BindingFlags.NonPublic);
        int patched = 0;
        var haBase = FindType("HashAlgorithm");
        if (haBase != null)
        {
            foreach (var m in haBase.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance))
            {
                if (m.Name != "ComputeHash") continue;
                var ps = m.GetParameters();
                bool isByteHash = (ps.Length == 1 && ps[0].ParameterType == typeof(byte[])) ||
                                  (ps.Length == 3 && ps[0].ParameterType == typeof(byte[]) &&
                                   ps[1].ParameterType == typeof(int) && ps[2].ParameterType == typeof(int));
                if (isByteHash)
                    if (TryPatch(harmonyType, harmony, m, prefix)) patched++;
            }
        }
        foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
        {
            Type[] types;
            try { types = asm.GetTypes(); }
            catch { continue; }
            foreach (var ty in types)
            {
                if (ty == null || ty.IsAbstract) continue;
                if (!ty.Name.Contains("MD5")) continue;
                foreach (var m in ty.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance))
                {
                    if (m.Name != "ComputeHash") continue;
                    var ps = m.GetParameters();
                    bool isByteHash = (ps.Length == 1 && ps[0].ParameterType == typeof(byte[])) ||
                                      (ps.Length == 3 && ps[0].ParameterType == typeof(byte[]) &&
                                       ps[1].ParameterType == typeof(int) && ps[2].ParameterType == typeof(int));
                    if (isByteHash)
                        if (TryPatch(harmonyType, harmony, m, prefix)) patched++;
                }
            }
        }
        MelonLogger.Msg("[KeyDumper] Hooked " + patched + " ComputeHash");
    }

    private static bool HashPrefix(byte[] __0)
    {
        if (__0 == null || __0.Length == 0) return true;
        string s;
        try { s = Encoding.UTF8.GetString(__0); }
        catch { return true; }
        if (!s.Contains(HashMarker)) return true;
        if (!_seenHash.Add(s)) return true;
        try
        {
            int idx = s.IndexOf(HashMarker);
            string api = s.Substring(0, idx);
            string param = s.Substring(idx + HashMarker.Length);
            var sb = new StringBuilder();
            sb.AppendLine("===== Hash input captured (HashAlgorithm.ComputeHash) =====");
            sb.AppendLine("  Full input = " + s);
            sb.AppendLine("  API name   = " + api);
            sb.AppendLine("  ObfuscateParam (after salt) = " + (param.Length == 0 ? "<empty>" : param));
            WriteOut(sb.ToString());
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] HashPrefix: " + ex); }
        return true;
    }

    // Fixed v3: static Encrypt/Decrypt has null __instance; v4: dump encryption
    // input (post-compression bytes) first 128 bytes
    private static bool EncryptPrefix(object __instance, byte[] __0)
    {
        try
        {
            if (__0 != null && __0.Length > 0)
            {
                var sb = new StringBuilder();
                sb.AppendLine("===== CipherAES.Encrypt input (post-compression / pre-encryption) =====");
                sb.AppendLine("  len=" + __0.Length);
                sb.AppendLine("  head=" + HexHead(__0, 128));
                WriteOut(sb.ToString());
            }
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] EncryptInput: " + ex); }
        if (_dumped) return true;
        if (__instance == null) return true;   // static method, no instance
        _dumped = true;
        try
        {
            var t = __instance.GetType();
            var sb = new StringBuilder();
            sb.AppendLine("===== Net.CipherAES instance fields (via Encrypt) =====");
            foreach (var f in t.GetFields(BindingFlags.Public | BindingFlags.NonPublic |
                                          BindingFlags.Instance | BindingFlags.Static))
            {
                try
                {
                    object v = f.IsStatic ? f.GetValue(null) : f.GetValue(__instance);
                    sb.AppendLine($"  {f.FieldType.Name} {f.Name} = {FormatVal(v)}");
                }
                catch (Exception ex) { sb.AppendLine($"  {f.Name} = <err {ex.Message}>"); }
            }
            WriteOut(sb.ToString());
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] prefix: " + ex); }
        return true;
    }

    private static string HexHead(byte[] b, int n)
    {
        if (b == null || b.Length == 0) return "(empty)";
        int take = Math.Min(b.Length, n);
        return BitConverter.ToString(b, 0, take).Replace("-", "");
    }

    // ------------------------------------------------------------------
    // v2 HTTP request capture (enhanced)
    // ------------------------------------------------------------------
    private static int _httpCount = 0;
    private const int MaxHttpCaptures = 20;

    private static void PatchHttp()
    {
        var harmonyType = FindHarmonyType();
        if (harmonyType == null) return;
        var harmony = CreateHarmonyInstance(harmonyType, "KeyDumper.Http");
        var prefix = typeof(KeyDumperMod).GetMethod("HttpReqPrefix",
            BindingFlags.Static | BindingFlags.NonPublic);
        int ok = 0;

        // v4: only hook methods, NOT property getters!
        //    Hooking HttpWebRequest property getters causes infinite recursion
        //    (getter -> prefix -> getter -> ...) leading to stack-overflow crash.
        //    Use NetHttpClient.Request/AddHeader hooks instead (see PatchNetHttpClientV3).
        var httpReqType = FindType("HttpWebRequest", t => t.FullName == "System.Net.HttpWebRequest");
        if (httpReqType == null) httpReqType = FindType("HttpWebRequest");
        if (httpReqType != null)
        {
            foreach (var m in httpReqType.GetMethods(BindingFlags.Public | BindingFlags.Instance))
            {
                if (m.Name == "GetResponse" && m.GetParameters().Length == 0)
                    if (TryPatch(harmonyType, harmony, m, prefix)) ok++;
                if (m.Name == "BeginGetResponse")
                    if (TryPatch(harmonyType, harmony, m, prefix)) ok++;
                if (m.Name == "GetRequestStream")
                    if (TryPatch(harmonyType, harmony, m, prefix)) ok++;
                if (m.Name == "BeginGetRequestStream")
                    if (TryPatch(harmonyType, harmony, m, prefix)) ok++;
            }
        }
        else
        {
            MelonLogger.Warning("[KeyDumper] HttpWebRequest not found");
        }

        // UnityWebRequest fallback
        var unityReqType = FindType("UnityWebRequest");
        if (unityReqType != null)
        {
            foreach (var m in unityReqType.GetMethods(BindingFlags.Public | BindingFlags.Instance))
            {
                if (m.Name == "SendWebRequest" && m.GetParameters().Length == 0)
                    if (TryPatch(harmonyType, harmony, m, prefix)) ok++;
            }
        }

        // v4: WebHeaderCollection property hooks also removed (same recursion risk);
        // Add/Set only log, no side effects
        MelonLogger.Msg("[KeyDumper] Hooked " + ok + " HTTP methods (v4, no property-getter recursion)");
    }

    // v4: only read URL from private field, do NOT read hooked properties
    // (Address/Headers getters are no longer hooked)
    private static bool HttpReqPrefix(object __instance)
    {
        if (_httpCount >= MaxHttpCaptures) return true;
        try
        {
            var t = __instance.GetType();
            string url = "";
            // HttpWebRequest stores URL in a private field (_Uri / _OriginUri / m_Uri)
            foreach (var fn in new[] { "_Uri", "_OriginUri", "m_Uri", "_RequestUri" })
            {
                var f = t.GetField(fn, BindingFlags.Instance | BindingFlags.NonPublic);
                if (f != null)
                {
                    try
                    {
                        var v = f.GetValue(__instance);
                        if (v != null) { url = v.ToString(); break; }
                    }
                    catch { }
                }
            }
            if (url.Length == 0) return true;
            if (!MatchesAnyFilter(url, UrlFilterPatterns)) return true;

            _httpCount++;
            var sb = new StringBuilder();
            sb.AppendLine("===== HTTP request capture #" + _httpCount + " (" + t.Name + ") =====");
            sb.AppendLine("  URL    = " + url);
            WriteOut(sb.ToString());
            MelonLogger.Msg("[KeyDumper] HTTP #" + _httpCount + ": " + url);
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] HttpReqPrefix: " + ex); }
        return true;
    }

    /// <summary>
    /// Returns true if <paramref name="input"/> contains at least one
    /// of the <paramref name="patterns"/> (case-sensitive).
    /// </summary>
    private static bool MatchesAnyFilter(string input, string[] patterns)
    {
        if (patterns == null || patterns.Length == 0) return true; // no filter = capture all
        foreach (var p in patterns)
        {
            if (input.Contains(p)) return true;
        }
        return false;
    }

    private static int _headerCount = 0;
    private static bool WebHeaderPrefix(object __instance, object __0, object __1)
    {
        if (_headerCount >= 60) return true;
        try
        {
            _headerCount++;
            var sb = new StringBuilder();
            sb.AppendLine("===== WebHeaderCollection header write #" + _headerCount + " =====");
            sb.AppendLine("  " + __0 + ": " + __1);
            WriteOut(sb.ToString());
        }
        catch { }
        return true;
    }

    // ------------------------------------------------------------------
    // v4: NetHttpClient Create/ctor/Request/AddHeader hooks
    //     Request(byte[], string, string) directly captures the
    //     compressed+encrypted request body + UA + method
    //     AddHeader(string, string) captures each request-header write
    // ------------------------------------------------------------------
    private static void PatchNetHttpClientV3()
    {
        var t = FindType("NetHttpClient");
        if (t == null) { MelonLogger.Warning("[KeyDumper] NetHttpClient not loaded yet"); return; }
        var harmonyType = FindHarmonyType();
        if (harmonyType == null) return;
        var harmony = CreateHarmonyInstance(harmonyType, "KeyDumper.NhcV4");
        var createPrefix = typeof(KeyDumperMod).GetMethod("NetHttpCreatePrefix",
            BindingFlags.Static | BindingFlags.NonPublic);
        var ctorPrefix = typeof(KeyDumperMod).GetMethod("NetHttpCtorPrefix",
            BindingFlags.Static | BindingFlags.NonPublic);
        var reqPrefix = typeof(KeyDumperMod).GetMethod("NetHttpRequestPrefix",
            BindingFlags.Static | BindingFlags.NonPublic);
        var hdrPrefix = typeof(KeyDumperMod).GetMethod("NetHttpAddHeaderPrefix",
            BindingFlags.Static | BindingFlags.NonPublic);
        int ok = 0;

        // Static factory Create
        foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static))
        {
            if (m.Name == "Create" || m.Name == "Get" || m.Name == "Open")
                if (TryPatch(harmonyType, harmony, m, createPrefix)) ok++;
        }
        // Constructor
        foreach (var c in t.GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance))
        {
            if (TryPatch(harmonyType, harmony, c, ctorPrefix)) ok++;
        }
        // Key methods: Request(body+UA+method) / AddHeader(headers) / AddCookie
        foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance))
        {
            if (m.Name == "Request" && m.GetParameters().Length == 3)
                if (TryPatch(harmonyType, harmony, m, reqPrefix)) ok++;
            if (m.Name == "AddHeader" && m.GetParameters().Length == 2)
                if (TryPatch(harmonyType, harmony, m, hdrPrefix)) ok++;
            if (m.Name == "AddCookie")
                if (TryPatch(harmonyType, harmony, m, hdrPrefix)) ok++;
        }
        MelonLogger.Msg("[KeyDumper] Hooked " + ok + " NetHttpClient Create/ctor/Request/AddHeader");
    }

    private static int _nhcReqCount = 0;
    private static bool NetHttpRequestPrefix(object __instance, byte[] __0, string __1, string __2)
    {
        if (_nhcReqCount >= 20) return true;
        try
        {
            _nhcReqCount++;
            var sb = new StringBuilder();
            sb.AppendLine("===== NetHttpClient.Request #" + _nhcReqCount + " =====");
            sb.AppendLine("  method    = " + (__2 ?? "?"));
            sb.AppendLine("  userAgent = " + (__1 ?? "?"));
            if (__0 != null)
            {
                sb.AppendLine("  body len  = " + __0.Length);
                sb.AppendLine("  body head = " + HexHead(__0, 256));
                // Attempt decryption to inspect plaintext / compression header
                try
                {
                    var cipherType = FindCipher();
                    if (cipherType != null)
                    {
                        var aes = cipherType.GetConstructor(Type.EmptyTypes)?.Invoke(null);
                        if (aes != null)
                        {
                            var decM = cipherType.GetMethod("Decrypt",
                                BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
                            if (decM != null)
                            {
                                var dec = decM.Invoke(aes, new object[] { __0 }) as byte[];
                                if (dec != null)
                                {
                                    sb.AppendLine("  decrypted head = " + HexHead(dec, 256));
                                    sb.AppendLine("  decrypted len  = " + dec.Length);
                                    // zlib header 78 9c / 78 da / 78 01 => zlib;
                                    // empty => raw deflate
                                    if (dec.Length >= 2)
                                    {
                                        if (dec[0] == 0x78 && (dec[1] == 0x9c || dec[1] == 0xda || dec[1] == 0x01))
                                            sb.AppendLine("  compress = zlib(0x78 xx)");
                                        else
                                            sb.AppendLine("  compress = other (non-zlib header, may be raw deflate)");
                                    }
                                }
                            }
                        }
                    }
                }
                catch (Exception ex) { sb.AppendLine("  decrypt err: " + ex.Message); }
            }
            WriteOut(sb.ToString());
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] NetHttpRequestPrefix: " + ex); }
        return true;
    }

    private static int _nhcHdrCount = 0;
    private static bool NetHttpAddHeaderPrefix(object __instance, string __0, string __1)
    {
        if (_nhcHdrCount >= 80) return true;
        try
        {
            _nhcHdrCount++;
            var sb = new StringBuilder();
            sb.AppendLine("===== NetHttpClient header write #" + _nhcHdrCount + " =====");
            sb.AppendLine("  " + (__0 ?? "?") + ": " + (__1 ?? "?"));
            WriteOut(sb.ToString());
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] NetHttpAddHeaderPrefix: " + ex); }
        return true;
    }

    // OperationManager.GetAccessToken — access token possibly carried in requests
    private static void PatchOperationManager()
    {
        var t = FindType("OperationManager");
        if (t == null) { MelonLogger.Warning("[KeyDumper] OperationManager not found"); return; }
        var harmonyType = FindHarmonyType();
        if (harmonyType == null) return;
        var harmony = CreateHarmonyInstance(harmonyType, "KeyDumper.OpMgr");
        var prefix = typeof(KeyDumperMod).GetMethod("AccessTokenPrefix",
            BindingFlags.Static | BindingFlags.NonPublic);
        int ok = 0;
        foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static))
        {
            if (m.Name.Contains("AccessToken") || m.Name.Contains("Token") ||
                m.Name.Contains("GetBaseUri") || m.Name.Contains("BaseUri"))
            {
                if (TryPatch(harmonyType, harmony, m, prefix)) ok++;
            }
        }
        MelonLogger.Msg("[KeyDumper] Hooked " + ok + " OperationManager token/baseUri methods");
    }

    private static int _tokenCount = 0;
    private static bool AccessTokenPrefix(object __instance, object[] __args)
    {
        if (_tokenCount >= 10) return true;
        try
        {
            _tokenCount++;
            var sb = new StringBuilder();
            sb.AppendLine("===== OperationManager method call #" + _tokenCount + " (" +
                          (__instance == null ? "static" : __instance.GetType().Name) + ") =====");
            if (__args != null)
            {
                for (int i = 0; i < __args.Length; i++)
                {
                    object a = __args[i];
                    string s = a == null ? "null" : a.ToString();
                    if (s.Length > 300) s = s.Substring(0, 300) + "...";
                    sb.AppendLine("  arg[" + i + "] (" + (a?.GetType().Name ?? "?") + ") = " + s);
                }
            }
            WriteOut(sb.ToString());
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] AccessTokenPrefix: " + ex); }
        return true;
    }

    private static int _nhcCreateCount = 0;
    private static bool NetHttpCreatePrefix(object[] __args)
    {
        if (_nhcCreateCount >= 8) return true;
        try
        {
            _nhcCreateCount++;
            var sb = new StringBuilder();
            sb.AppendLine("===== NetHttpClient.Create #" + _nhcCreateCount + " =====");
            if (__args != null)
            {
                for (int i = 0; i < __args.Length; i++)
                {
                    object a = __args[i];
                    string s = a == null ? "null" : a.ToString();
                    if (s.Length > 500) s = s.Substring(0, 500) + "...";
                    sb.AppendLine("  arg[" + i + "] (" + (a?.GetType().Name ?? "?") + ") = " + s);
                }
            }
            WriteOut(sb.ToString());
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] NetHttpCreatePrefix: " + ex); }
        return true;
    }

    private static int _nhcCtorCount = 0;
    private static bool NetHttpCtorPrefix(object __instance, object[] __args)
    {
        if (_nhcCtorCount >= 8) return true;
        try
        {
            _nhcCtorCount++;
            var sb = new StringBuilder();
            sb.AppendLine("===== NetHttpClient ctor #" + _nhcCtorCount + " =====");
            if (__args != null)
            {
                for (int i = 0; i < __args.Length; i++)
                {
                    object a = __args[i];
                    string s = a == null ? "null" : a.ToString();
                    if (s.Length > 500) s = s.Substring(0, 500) + "...";
                    sb.AppendLine("  arg[" + i + "] (" + (a?.GetType().Name ?? "?") + ") = " + s);
                }
            }
            WriteOut(sb.ToString());
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] NetHttpCtorPrefix: " + ex); }
        return true;
    }

    // ------------------------------------------------------------------
    // v3: Net.Packet.Packet hook — core!
    // ------------------------------------------------------------------
    private static void PatchPacket()
    {
        var packetType = FindType("Packet", t => t.Namespace == "Net.Packet");
        if (packetType == null)
        {
            MelonLogger.Warning("[KeyDumper] Net.Packet.Packet not found");
            return;
        }
        var harmonyType = FindHarmonyType();
        if (harmonyType == null) return;
        var harmony = CreateHarmonyInstance(harmonyType, "KeyDumper.Packet");
        int ok = 0;

        // set_State postfix — when request assembly is complete
        var stateProp = packetType.GetProperty("State");
        if (stateProp != null && stateProp.SetMethod != null)
        {
            var postfix = typeof(KeyDumperMod).GetMethod("PacketStatePostfix",
                BindingFlags.Static | BindingFlags.NonPublic);
            if (TryPatch(harmonyType, harmony, stateProp.SetMethod, null, postfix)) ok++;
        }

        // ProcImpl prefix — when response processing begins, Client is ready
        var procImpl = packetType.GetMethod("ProcImpl",
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
        if (procImpl != null)
        {
            var prefix = typeof(KeyDumperMod).GetMethod("PacketProcPrefix",
                BindingFlags.Static | BindingFlags.NonPublic);
            if (TryPatch(harmonyType, harmony, procImpl, prefix)) ok++;
        }

        // Obfuscator static — URL obfuscation
        foreach (var m in packetType.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static))
        {
            if (m.Name == "Obfuscator")
            {
                var prefix = typeof(KeyDumperMod).GetMethod("ObfuscatorPrefix",
                    BindingFlags.Static | BindingFlags.NonPublic);
                if (TryPatch(harmonyType, harmony, m, prefix)) ok++;
            }
        }

        MelonLogger.Msg("[KeyDumper] Hooked " + ok + " Packet methods (State/ProcImpl/Obfuscator)");
    }

    private static readonly HashSet<object> _packetSeen = new HashSet<object>();

    private static void PacketStatePostfix(object __instance)
    {
        try
        {
            var t = __instance.GetType();
            var stateProp = t.GetProperty("State");
            if (stateProp == null) return;
            string state = stateProp.GetValue(__instance, null)?.ToString() ?? "";
            if (!state.Contains("Ready")) return;

            // Deep-dump each Packet instance only once
            if (!_packetSeen.Add(__instance)) return;

            var sb = new StringBuilder();
            sb.AppendLine("===== Packet.set_State(Ready) dump =====");

            // Query plaintext
            var queryProp = t.GetProperty("Query") ?? t.GetProperty("query");
            if (queryProp != null)
            {
                var query = queryProp.GetValue(__instance, null);
                if (query != null)
                {
                    sb.AppendLine("  Query type = " + query.GetType().FullName);
                    var apiProp = query.GetType().GetProperty("Api");
                    if (apiProp != null)
                        try { sb.AppendLine("  Query.Api = " + apiProp.GetValue(query, null)); } catch { }
                    var getReq = query.GetType().GetMethod("GetRequest");
                    if (getReq != null)
                        try
                        {
                            string req = getReq.Invoke(query, null) as string;
                            if (req != null)
                            {
                                if (req.Length > 800) req = req.Substring(0, 800) + "...";
                                sb.AppendLine("  Query.GetRequest() = " + req);
                            }
                        }
                        catch (Exception ex) { sb.AppendLine("  GetRequest err: " + ex.Message); }
                }
            }

            WriteOut(sb.ToString());
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] PacketStatePostfix: " + ex); }
    }

    private static readonly HashSet<object> _procSeen = new HashSet<object>();

    private static bool PacketProcPrefix(object __instance)
    {
        try
        {
            var t = __instance.GetType();
            var stateProp = t.GetProperty("State");
            string state = stateProp?.GetValue(__instance, null)?.ToString() ?? "";

            // Deep-dump first 4 Packet instances (find Client -> NetHttpClient ->
            // HttpWebRequest -> Headers)
            if (_procSeen.Count < 4)
            {
                var sb = new StringBuilder();
                sb.AppendLine("===== Packet.ProcImpl prefix (State=" + state + ") =====");
                var seen = new HashSet<object>();
                DumpObjectDeep(__instance, "Packet", sb, 0, 3, seen);
                WriteOut(sb.ToString());
                _procSeen.Add(__instance);
            }
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] PacketProcPrefix: " + ex); }
        return true;
    }

    private static bool ObfuscatorPrefix(object __0)
    {
        try
        {
            if (__0 == null) return true;
            string s = __0.ToString();
            if (!MatchesAnyFilter(s, ObfuscatorFilterPatterns)) return true;
            var sb = new StringBuilder();
            sb.AppendLine("===== Packet.Obfuscator input =====");
            sb.AppendLine("  " + s);
            WriteOut(sb.ToString());
        }
        catch { }
        return true;
    }

    // ------------------------------------------------------------------
    // Deep field dump (v3 core utility)
    // ------------------------------------------------------------------
    private static void DumpObjectDeep(object obj, string label, StringBuilder sb, int depth, int maxDepth, HashSet<object> seen)
    {
        if (obj == null || depth > maxDepth) return;
        if (seen.Contains(obj)) { sb.AppendLine(new string(' ', depth * 2) + "[" + label + "] = <cycle>"); return; }
        seen.Add(obj);

        var t = obj.GetType();
        sb.AppendLine(new string(' ', depth * 2) + "[" + label + "] (" + t.FullName + ")");

        // If HttpWebRequest, prioritize dumping all Headers
        if (t.FullName == "System.Net.HttpWebRequest")
        {
            try
            {
                var headersProp = t.GetProperty("Headers");
                var headers = headersProp?.GetValue(obj, null);
                if (headers != null)
                {
                    sb.AppendLine(new string(' ', depth * 2) + "  >> HttpWebRequest.Headers:");
                    var allKeysProp = headers.GetType().GetProperty("AllKeys");
                    if (allKeysProp != null)
                    {
                        var keys = (string[])allKeysProp.GetValue(headers, null);
                        if (keys != null)
                        {
                            var idxProp = headers.GetType().GetProperty("Item", new[] { typeof(string) });
                            foreach (var k in keys)
                            {
                                string v = "";
                                if (idxProp != null)
                                    try { v = idxProp.GetValue(headers, new object[] { k })?.ToString() ?? ""; }
                                    catch { }
                                sb.AppendLine(new string(' ', depth * 2) + "    " + k + ": " + v);
                            }
                        }
                    }
                }
            }
            catch (Exception ex) { sb.AppendLine(new string(' ', depth * 2) + "  Headers err: " + ex.Message); }
        }

        foreach (var f in t.GetFields(BindingFlags.Public | BindingFlags.NonPublic |
                                      BindingFlags.Instance | BindingFlags.Static))
        {
            object v;
            try { v = f.IsStatic ? f.GetValue(null) : f.GetValue(obj); }
            catch { continue; }

            if (v == null)
            {
                sb.AppendLine(new string(' ', depth * 2) + "  " + f.FieldType.Name + " " + f.Name + " = null");
                continue;
            }

            var vt = v.GetType();
            string simple = IsSimpleType(vt);

            if (simple != null)
            {
                string s;
                if (v is byte[] bb)
                {
                    s = "0x" + (bb.Length == 0 ? "" : BitConverter.ToString(bb, 0, Math.Min(bb.Length, 64)));
                    if (bb.Length > 64) s += "...(" + bb.Length + "B)";
                }
                else
                {
                    s = v.ToString();
                    if (s.Length > 200) s = s.Substring(0, 200) + "...";
                }
                sb.AppendLine(new string(' ', depth * 2) + "  " + f.FieldType.Name + " " + f.Name + " = " + s);
            }
            else if (depth < maxDepth)
            {
                DumpObjectDeep(v, f.Name, sb, depth + 1, maxDepth, seen);
            }
            else
            {
                sb.AppendLine(new string(' ', depth * 2) + "  " + f.FieldType.Name + " " + f.Name + " = <" + vt.Name + ">");
            }
        }
    }

    private static string IsSimpleType(Type t)
    {
        if (t.IsPrimitive || t.IsEnum) return "v";
        if (t == typeof(string)) return "v";
        if (t == typeof(decimal)) return "v";
        if (t == typeof(byte[])) return "b";
        if (t == typeof(Type)) return "v";
        if (t == typeof(Uri)) return "v";
        if (t.FullName == null) return "v";
        if (t.FullName.StartsWith("System.") &&
            !t.FullName.Contains("Net.HttpWebRequest") &&
            !t.FullName.Contains("Net.WebHeaderCollection") &&
            !t.FullName.StartsWith("System.Collections")) return "v";
        if (t.IsGenericType && t.GetGenericTypeDefinition() == typeof(Nullable<>)) return "v";
        if (t.FullName.StartsWith("Net.")) return null;   // Net.* recurse
        if (t.FullName.Contains("HttpWebRequest") || t.FullName.Contains("WebHeaderCollection")) return null;
        if (t.FullName.StartsWith("System.Collections")) return null;  // collections: recurse to see contents
        return null;
    }

    // ------------------------------------------------------------------
    private static void WriteOut(string s)
    {
        try
        {
            File.AppendAllText(OutPath, s + "\n");
            MelonLogger.Msg(s);
        }
        catch (Exception ex) { MelonLogger.Error("[KeyDumper] write: " + ex); }
    }
}
