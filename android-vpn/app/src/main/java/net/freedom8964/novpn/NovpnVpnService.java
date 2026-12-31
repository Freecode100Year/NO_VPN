package net.freedom8964.novpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.List;

import hev.htproxy.TProxyService;

/**
 * Non-root DPI-bypass tunnel.
 *
 * VpnService captures all traffic into a tun device; hev-socks5-tunnel (in-process) turns the
 * tun's IP packets into SOCKS5 and hands them to ByeDPI (ciadpi), a local SOCKS5 proxy that
 * applies the DPI desync and then connects out directly. The app disallows itself from the VPN,
 * so ciadpi's own outbound sockets bypass the tun (no loop) — this is what makes it work
 * without root.
 */
public class NovpnVpnService extends VpnService {

    public static final String ACTION_CONNECT = "net.freedom8964.novpn.CONNECT";
    public static final String ACTION_DISCONNECT = "net.freedom8964.novpn.DISCONNECT";
    public static final String EXTRA_STRATEGY = "strategy";

    public static final String DEFAULT_STRATEGY = "-Kt,h -s1+s -f-1 -t 8";
    private static final String TAG = "NO_VPN";
    private static final String CHANNEL = "novpn";
    private static final int SOCKS_PORT = 1080;

    private static volatile boolean running = false;

    private ParcelFileDescriptor tun;
    private Process ciadpi;

    public static boolean isRunning() { return running; }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_DISCONNECT.equals(action)) {
            stopTunnel();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        String strategy = intent != null ? intent.getStringExtra(EXTRA_STRATEGY) : null;
        if (strategy == null || strategy.trim().isEmpty()) strategy = DEFAULT_STRATEGY;
        startForeground(1, buildNotification());
        final String s = strategy;
        new Thread(() -> startTunnel(s)).start();
        return START_STICKY;
    }

    private synchronized void startTunnel(String strategy) {
        if (running) return;
        try {
            startCiadpi(strategy);

            VpnService.Builder b = new Builder();
            b.setSession("NO_VPN");
            b.setMtu(8500);
            b.addAddress("10.25.0.1", 30);
            b.addAddress("fd00:2581:7a3c::1", 64);
            b.addRoute("0.0.0.0", 0);
            b.addRoute("::", 0);
            b.addDnsServer("1.1.1.1");
            b.addDnsServer("8.8.8.8");
            // Our own sockets (ciadpi's outbound) must NOT go through the tun, or it loops.
            try { b.addDisallowedApplication(getPackageName()); } catch (Exception ignored) {}
            b.setBlocking(false);

            tun = b.establish();
            if (tun == null) {
                Log.e(TAG, "establish() returned null");
                stopSelf();
                return;
            }

            String cfg = writeHevConfig();
            boolean ok = TProxyService.TProxyStartService(cfg, tun.getFd());
            if (!ok) {
                Log.e(TAG, "TProxyStartService failed");
                stopTunnel();
                stopSelf();
                return;
            }
            running = true;
            Log.i(TAG, "tunnel up");
        } catch (Exception e) {
            Log.e(TAG, "startTunnel error", e);
            stopTunnel();
            stopSelf();
        }
    }

    private synchronized void stopTunnel() {
        running = false;
        try { TProxyService.TProxyStopService(); } catch (Throwable ignored) {}
        if (ciadpi != null) {
            ciadpi.destroy();
            ciadpi = null;
        }
        if (tun != null) {
            try { tun.close(); } catch (Exception ignored) {}
            tun = null;
        }
    }

    private void startCiadpi(String strategy) throws Exception {
        String bin = getApplicationInfo().nativeLibraryDir + "/libciadpi.so";
        List<String> cmd = new ArrayList<>();
        cmd.add(bin);
        cmd.add("-i"); cmd.add("127.0.0.1");
        cmd.add("-p"); cmd.add(String.valueOf(SOCKS_PORT));
        for (String tok : strategy.trim().split("\\s+")) {
            if (!tok.isEmpty()) cmd.add(tok);
        }
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        pb.redirectOutput(new File(getFilesDir(), "ciadpi.log"));
        ciadpi = pb.start();
        // Give it a moment to bind the listening socket before the tunnel starts using it.
        Thread.sleep(400);
    }

    private String writeHevConfig() throws Exception {
        String yaml = "tunnel:\n"
                + "  mtu: 8500\n"
                + "socks5:\n"
                + "  port: " + SOCKS_PORT + "\n"
                + "  address: 127.0.0.1\n"
                + "  udp: 'udp'\n"
                + "misc:\n"
                + "  task-stack-size: 20480\n"
                + "  log-level: warn\n";
        File f = new File(getFilesDir(), "hev.yml");
        try (FileOutputStream o = new FileOutputStream(f)) {
            o.write(yaml.getBytes("UTF-8"));
        }
        return f.getAbsolutePath();
    }

    private Notification buildNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(new NotificationChannel(
                    CHANNEL, "NO_VPN", NotificationManager.IMPORTANCE_LOW));
        }
        PendingIntent pi = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this, CHANNEL)
                .setContentTitle("NO_VPN 已连接")
                .setContentText("正在直连突破 DPI 封锁（免 root）")
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }

    @Override
    public void onRevoke() {
        stopTunnel();
        stopForeground(true);
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopTunnel();
        super.onDestroy();
    }
}
