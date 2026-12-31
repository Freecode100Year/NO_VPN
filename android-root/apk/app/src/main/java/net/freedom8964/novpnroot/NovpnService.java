package net.freedom8964.novpnroot;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.IBinder;

/** Foreground service that keeps the root engine alive and visible while it runs. */
public class NovpnService extends Service {

    public static final String ACTION_START = "net.freedom8964.novpnroot.START";
    public static final String ACTION_STOP = "net.freedom8964.novpnroot.STOP";
    private static final String CHANNEL = "novpn";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_STOP.equals(action)) {
            new Thread(() -> {
                Engine.stop(this);
                stopForeground(true);
                stopSelf();
            }).start();
            return START_NOT_STICKY;
        }
        startForeground(1, buildNotification());
        new Thread(() -> Engine.start(this)).start();
        return START_STICKY;
    }

    private Notification buildNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(new NotificationChannel(
                    CHANNEL, "NO_VPN", NotificationManager.IMPORTANCE_LOW));
        }
        return new Notification.Builder(this, CHANNEL)
                .setContentTitle("NO_VPN·Root 运行中")
                .setContentText("正在直连突破 DPI 封锁")
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setOngoing(true)
                .build();
    }

    @Override
    public void onDestroy() {
        // Best-effort cleanup if the system kills us.
        Engine.stop(this);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
