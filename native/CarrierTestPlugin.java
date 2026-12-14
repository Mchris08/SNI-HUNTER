package com.snihunter.app;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Handler;
import android.os.Looper;
import android.telephony.TelephonyManager;
import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

@CapacitorPlugin(name = "CarrierTest")
public class CarrierTestPlugin extends Plugin {

    @PluginMethod
    public void info(PluginCall call) {
        TelephonyManager tm = (TelephonyManager) getContext().getSystemService(Context.TELEPHONY_SERVICE);
        JSObject o = new JSObject();
        o.put("carrier", tm.getNetworkOperatorName());
        o.put("mccmnc", tm.getNetworkOperator());
        o.put("country", tm.getNetworkCountryIso());
        call.resolve(o);
    }

    @PluginMethod
    public void copy(final PluginCall call) {
        final String text = call.getString("text", "");
        getActivity().runOnUiThread(() -> {
            ClipboardManager cm = (ClipboardManager) getContext().getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("SNIHunter", text));
            call.resolve();
        });
    }

    @PluginMethod
    public void test(final PluginCall call) {
        final JSArray hosts = call.getArray("hosts");
        final int timeout = call.getInt("timeout", 6000);
        final int port = call.getInt("port", 443);
        final String mode = call.getString("mode", "tls");
        final ConnectivityManager cm = (ConnectivityManager) getContext().getSystemService(Context.CONNECTIVITY_SERVICE);
        NetworkRequest req = new NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build();
        final boolean[] done = {false};
        final ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(final Network n) {
                synchronized (done) {
                    if (done[0]) return;
                    done[0] = true;
                }
                final ConnectivityManager.NetworkCallback self = this;
                new Thread(() -> run(call, n, hosts, port, timeout, mode, cm, self)).start();
            }
        };
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            synchronized (done) {
                if (done[0]) return;
                done[0] = true;
            }
            try { cm.unregisterNetworkCallback(cb); } catch (Exception e) { }
            call.reject("No cellular network available. Turn on mobile data / insert SIM.");
        }, 12000);
        cm.requestNetwork(req, cb);
    }

    private void run(PluginCall call, final Network net, JSArray hosts, final int port, final int timeout, final String mode,
                     ConnectivityManager cm, ConnectivityManager.NetworkCallback cb) {
        try {
            TrustManager[] trust = new TrustManager[]{new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) { }
                public void checkServerTrusted(X509Certificate[] c, String a) { }
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }};
            final SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trust, null);
            ExecutorService ex = Executors.newFixedThreadPool(8);
            List<Future<JSObject>> fs = new ArrayList<>();
            for (int i = 0; i < hosts.length(); i++) {
                final String h = hosts.getString(i);
                fs.add(ex.submit(() -> one(net, ctx, h, port, timeout, mode)));
            }
            JSArray out = new JSArray();
            for (Future<JSObject> f : fs) out.put(f.get());
            ex.shutdown();
            JSObject res = new JSObject();
            res.put("results", out);
            call.resolve(res);
        } catch (Exception e) {
            call.reject("Test failed: " + e.getMessage());
        } finally {
            try { cm.unregisterNetworkCallback(cb); } catch (Exception e) { }
        }
    }

    private JSObject one(Network net, SSLContext ctx, String host, int port, int timeout, String mode) {
        JSObject r = new JSObject();
        r.put("host", host);
        r.put("dns", false);
        long t = System.currentTimeMillis();
        Socket s = null;
        try {
            InetAddress[] addrs = net.getAllByName(host);
            r.put("dns", true);
            if (mode.equals("dns")) {
                r.put("ok", true);
            } else if (mode.equals("tcp")) {
                s = new Socket();
                net.bindSocket(s);
                s.connect(new InetSocketAddress(addrs[0], port), timeout);
                r.put("ok", true);
            } else if (mode.equals("http")) {
                s = new Socket();
                net.bindSocket(s);
                s.connect(new InetSocketAddress(addrs[0], 80), timeout);
                s.setSoTimeout(timeout);
                OutputStream os = s.getOutputStream();
                os.write(("HEAD / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n").getBytes("US-ASCII"));
                os.flush();
                BufferedReader br = new BufferedReader(new InputStreamReader(s.getInputStream(), "US-ASCII"));
                String line = br.readLine();
                boolean ok = line != null && line.startsWith("HTTP/");
                String loc = null, h;
                int n = 0;
                while (ok && n++ < 40 && (h = br.readLine()) != null && h.length() > 0) {
                    if (h.toLowerCase().startsWith("location:")) loc = h.substring(9).trim().toLowerCase();
                }
                if (ok && line.contains(" 30") && loc != null && !loc.contains(host.toLowerCase())) {
                    ok = false;
                    r.put("error", "PortalRedirect");
                }
                r.put("ok", ok);
                if (line != null) r.put("status", line);
            } else {
                s = new Socket();
                net.bindSocket(s);
                s.connect(new InetSocketAddress(addrs[0], port), timeout);
                s.setSoTimeout(timeout);
                SSLSocket ss = (SSLSocket) ctx.getSocketFactory().createSocket(s, host, port, true);
                SSLParameters p = ss.getSSLParameters();
                p.setServerNames(Collections.singletonList(new SNIHostName(host)));
                ss.setSSLParameters(p);
                ss.startHandshake();
                r.put("ok", true);
                r.put("tls", ss.getSession().getProtocol());
                ss.close();
            }
        } catch (Exception e) {
            r.put("ok", false);
            r.put("error", e.getClass().getSimpleName());
        } finally {
            try { if (s != null) s.close(); } catch (Exception x) { }
        }
        r.put("ms", System.currentTimeMillis() - t);
        return r;
    }
}
