package net.freedom8964.novpnroot;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.TextView;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {

    private Button toggle;
    private TextView status;
    private TextView log;
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean busy = false;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_main);
        toggle = findViewById(R.id.toggle);
        status = findViewById(R.id.status);
        log = findViewById(R.id.log);

        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
        }

        toggle.setOnClickListener(v -> onToggle());
        refresh();
    }

    private void onToggle() {
        if (busy) return;
        busy = true;
        toggle.setEnabled(false);
        status.setText("状态：处理中…");
        io.execute(() -> {
            boolean running = Engine.isRunning(this);
            final String out;
            if (running) {
                Intent i = new Intent(this, NovpnService.class).setAction(NovpnService.ACTION_STOP);
                startService(i);
                out = Engine.stop(this);
            } else {
                if (!Engine.hasRoot()) {
                    ui.post(() -> {
                        status.setText("状态：没有 root 权限");
                        log.setText("无法获取 root。请确认手机已 root（Magisk 等），并在弹出的授权框里允许本应用使用 root。");
                        busy = false;
                        toggle.setEnabled(true);
                    });
                    return;
                }
                Intent i = new Intent(this, NovpnService.class).setAction(NovpnService.ACTION_START);
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(i); else startService(i);
                out = Engine.start(this);
            }
            ui.post(() -> { busy = false; toggle.setEnabled(true); });
            refreshAfter(out);
        });
    }

    private void refresh() {
        io.execute(() -> {
            boolean running = Engine.isRunning(this);
            String tail = Engine.tailLog(this);
            ui.post(() -> {
                status.setText(running ? "状态：运行中 ✓" : "状态：未运行");
                toggle.setText(running ? "停止" : "启动");
                if (tail != null && !tail.trim().isEmpty()) log.setText(tail);
            });
        });
    }

    private void refreshAfter(String actionOutput) {
        ui.post(() -> { if (actionOutput != null && !actionOutput.trim().isEmpty()) log.setText(actionOutput); });
        ui.postDelayed(this::refresh, 1200);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }
}
