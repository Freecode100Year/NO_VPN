package net.freedom8964.novpnroot;

import android.content.Context;
import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;

/** Runs the zapret2 nfqws2 engine as root. All heavy lifting goes through su. */
public final class Engine {

    private Engine() {}

    private static File workDir(Context ctx) {
        File d = new File(ctx.getFilesDir(), "run");
        d.mkdirs();
        return d;
    }

    private static File luaDir(Context ctx) {
        return new File(ctx.getFilesDir(), "lua");
    }

    private static File scriptFile(Context ctx) {
        return new File(ctx.getFilesDir(), "novpn-run.sh");
    }

    private static String nfqwsBin(Context ctx) {
        return ctx.getApplicationInfo().nativeLibraryDir + "/libnfqws2.so";
    }

    /** Copy an asset to a destination file, overwriting. */
    private static void copyAsset(Context ctx, String assetPath, File dest) throws Exception {
        dest.getParentFile().mkdirs();
        try (InputStream in = ctx.getAssets().open(assetPath);
             OutputStream out = new FileOutputStream(dest)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        }
    }

    /** Extract the lua scripts and control script from assets into filesDir. */
    public static void install(Context ctx) throws Exception {
        copyAsset(ctx, "lua/zapret-lib.lua", new File(luaDir(ctx), "zapret-lib.lua"));
        copyAsset(ctx, "lua/zapret-antidpi.lua", new File(luaDir(ctx), "zapret-antidpi.lua"));
        copyAsset(ctx, "novpn-run.sh", scriptFile(ctx));
    }

    /** Run a command line as root via su -c. Returns combined stdout+stderr. */
    public static String runSu(String cmd) {
        StringBuilder sb = new StringBuilder();
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
                 BufferedReader e = new BufferedReader(new InputStreamReader(p.getErrorStream()))) {
                String line;
                while ((line = r.readLine()) != null) sb.append(line).append('\n');
                while ((line = e.readLine()) != null) sb.append(line).append('\n');
            }
            p.waitFor();
        } catch (Exception ex) {
            sb.append("su 调用失败：").append(ex.getMessage()).append('\n');
            sb.append("（这台手机可能没有 root，或没有授予本应用 root 权限。）\n");
        } finally {
            if (p != null) p.destroy();
        }
        return sb.toString();
    }

    public static boolean hasRoot() {
        String out = runSu("id -u");
        return out.contains("0");
    }

    private static String env(Context ctx) {
        return "NFQWS2_BIN=\"" + nfqwsBin(ctx) + "\" "
                + "LUA_DIR=\"" + luaDir(ctx).getAbsolutePath() + "\" "
                + "WORKDIR=\"" + workDir(ctx).getAbsolutePath() + "\" ";
    }

    public static String start(Context ctx) {
        try {
            install(ctx);
        } catch (Exception ex) {
            return "释放脚本失败：" + ex.getMessage();
        }
        String sh = scriptFile(ctx).getAbsolutePath();
        return runSu(env(ctx) + "sh " + sh + " start");
    }

    public static String stop(Context ctx) {
        String sh = scriptFile(ctx).getAbsolutePath();
        return runSu(env(ctx) + "sh " + sh + " stop");
    }

    public static boolean isRunning(Context ctx) {
        String sh = scriptFile(ctx).getAbsolutePath();
        return runSu(env(ctx) + "sh " + sh + " status").contains("RUNNING");
    }

    public static String tailLog(Context ctx) {
        File log = new File(workDir(ctx), "nfqws2.log");
        return runSu("tail -n 200 \"" + log.getAbsolutePath() + "\" 2>/dev/null");
    }
}
