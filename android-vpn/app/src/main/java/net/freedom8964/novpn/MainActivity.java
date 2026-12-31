package net.freedom8964.novpn;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

import java.io.File;
import java.io.FileInputStream;
import java.io.ByteArrayOutputStream;

public class MainActivity extends Activity {

    private static final int REQ_VPN = 10;

    private Button toggle;
    private TextView status;
    private TextView log;
    private EditText strategy;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable ticker = new Runnable() {
        @Override public void run() {
            refresh();
            ui.postDelayed(this, 1500);
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_main);
        toggle = findViewById(R.id.toggle);
        status = findViewById(R.id.status);
        log = findViewById(R.id.log);
        strategy = findViewById(R.id.strategy);

        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
        }

        toggle.setOnClickListener(v -> onToggle());
    }

    private void onToggle() {
        if (NovpnVpnService.isRunning()) {
            startService(new Intent(this, NovpnVpnService.class).setAction(NovpnVpnService.ACTION_DISCONNECT));
        } else {
            Intent prepare = VpnService.prepare(this);
            if (prepare != null) {
                startActivityForResult(prepare, REQ_VPN);
            } else {
                onActivityResult(REQ_VPN, RESULT_OK, null);
            }
        }
        ui.postDelayed(this::refresh, 500);
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_VPN && res == RESULT_OK) {
            Intent i = new Intent(this, NovpnVpnService.class).setAction(NovpnVpnService.ACTION_CONNECT);
            String s = strategy.getText().toString().trim();
            if (!s.isEmpty()) i.putExtra(NovpnVpnService.EXTRA_STRATEGY, s);
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(i); else startService(i);
        }
    }

    private void refresh() {
        boolean on = NovpnVpnService.isRunning();
        status.setText(on ? "状态：已连接 ✓" : "状态：未连接");
        toggle.setText(on ? "断开" : "连接");
        String tail = readLog();
        if (!tail.isEmpty()) log.setText(tail);
    }

    private String readLog() {
        File f = new File(getFilesDir(), "ciadpi.log");
        if (!f.exists()) return "";
        try (FileInputStream in = new FileInputStream(f)) {
            long skip = f.length() - 4000;
            if (skip > 0) in.skip(skip);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toString("UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        ui.post(ticker);
    }

    @Override
    protected void onPause() {
        super.onPause();
        ui.removeCallbacks(ticker);
    }
}
