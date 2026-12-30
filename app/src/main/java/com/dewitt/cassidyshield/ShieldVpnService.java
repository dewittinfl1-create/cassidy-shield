package com.dewitt.cassidyshield;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Cassidy Shield local VPN: DNS-only tunnel.
 *
 * Honest mechanics: Android allows ONE VPN at a time, so Shield
 * and Tailscale cannot run together. The tunnel routes ONLY the
 * fake DNS server address (10.111.222.1) — all other traffic
 * flows normally, untouched. Each DNS question is matched
 * locally against the blocklists: blocked domains get an
 * NXDOMAIN answer, allowed questions are forwarded to the
 * upstream resolver Chris picked. No HTTPS filtering, no
 * traffic inspection, nothing leaves the phone except allowed
 * DNS questions to that resolver.
 */
public class ShieldVpnService extends VpnService {

    static final String ACTION_START =
            "com.dewitt.cassidyshield.START";
    static final String ACTION_STOP =
            "com.dewitt.cassidyshield.STOP";
    private static final String VPN_ADDRESS = "10.111.222.2";
    private static final String DNS_ADDRESS = "10.111.222.1";

    static volatile boolean running = false;
    private static volatile ShieldVpnService instance;

    private ParcelFileDescriptor tunnel;
    private FileOutputStream tunnelOut;
    private Thread readerThread;
    private ExecutorService workers;
    private volatile boolean alive = false;
    private Lists lists;

    static Lists sharedLists(android.content.Context ctx) {
        if (instance != null && instance.lists != null) {
            return instance.lists;
        }
        Lists l = new Lists(ctx);
        l.reload();
        return l;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        try {
            if (intent != null && ACTION_STOP.equals(intent.getAction())) {
                stopShield();
                return START_NOT_STICKY;
            }
            startShield();
        } catch (Throwable t) {
            running = false;
        }
        return START_STICKY;
    }

    private synchronized void startShield() {
        if (alive) return;
        instance = this;
        lists = new Lists(this);
        lists.reload();

        Builder builder = new Builder();
        builder.setSession("Cassidy Shield");
        builder.addAddress(VPN_ADDRESS, 32);
        builder.addDnsServer(DNS_ADDRESS);
        builder.addRoute(DNS_ADDRESS, 32);
        builder.setMtu(1500);
        builder.setBlocking(true);
        // Never filter our own list downloads / DNS forwarding.
        try { builder.addDisallowedApplication(getPackageName()); }
        catch (Throwable ignored) { }
        // Chris's per-app bypass list.
        try {
            for (String pkg : lists.bypassApps()) {
                try { builder.addDisallowedApplication(pkg); }
                catch (Throwable ignored) { }
            }
        } catch (Throwable ignored) { }

        tunnel = builder.establish();
        if (tunnel == null) {
            running = false;
            return;
        }
        tunnelOut = new FileOutputStream(tunnel.getFileDescriptor());
        alive = true;
        running = true;
        workers = Executors.newFixedThreadPool(8);
        showNotification();
        readerThread = new Thread(this::readLoop, "shield-dns");
        readerThread.setDaemon(true);
        readerThread.start();
    }

    private synchronized void stopShield() {
        alive = false;
        running = false;
        try { if (workers != null) workers.shutdownNow(); }
        catch (Throwable ignored) { }
        try { if (tunnel != null) tunnel.close(); }
        catch (Throwable ignored) { }
        tunnel = null;
        try { stopForeground(true); } catch (Throwable ignored) { }
        stopSelf();
    }

    @Override
    public void onRevoke() {
        try { stopShield(); } catch (Throwable ignored) { }
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        alive = false;
        running = false;
        try { if (tunnel != null) tunnel.close(); }
        catch (Throwable ignored) { }
        super.onDestroy();
    }

    private void showNotification() {
        try {
            NotificationManager nm =
                    getSystemService(NotificationManager.class);
            if (nm != null) {
                NotificationChannel ch = new NotificationChannel(
                        "shield", "Cassidy Shield",
                        NotificationManager.IMPORTANCE_LOW);
                nm.createNotificationChannel(ch);
            }
            Intent open = new Intent(this, MainActivity.class);
            PendingIntent pi = PendingIntent.getActivity(this, 0, open,
                    PendingIntent.FLAG_UPDATE_CURRENT
                            | PendingIntent.FLAG_IMMUTABLE);
            Notification n = new Notification.Builder(this, "shield")
                    .setContentTitle("Cassidy Shield is on")
                    .setContentText("Blocking ads and trackers at "
                            + "the DNS level.")
                    .setSmallIcon(android.R.drawable.ic_lock_lock)
                    .setContentIntent(pi)
                    .setOngoing(true)
                    .build();
            startForeground(1, n);
        } catch (Throwable ignored) {
            // Tunnel still works without the notification.
        }
    }

    private void readLoop() {
        byte[] buffer = new byte[32767];
        try (FileInputStream in =
                     new FileInputStream(tunnel.getFileDescriptor())) {
            while (alive) {
                int len = in.read(buffer);
                if (len <= 0) {
                    if (!alive) break;
                    continue;
                }
                final byte[] packet = new byte[len];
                System.arraycopy(buffer, 0, packet, 0, len);
                try {
                    workers.execute(() -> handlePacket(packet));
                } catch (Throwable t) {
                    handlePacket(packet);
                }
            }
        } catch (Throwable t) {
            // Tunnel closed (stopped or revoked).
        } finally {
            running = false;
            alive = false;
        }
    }

    private void handlePacket(byte[] packet) {
        try {
            if (packet.length < 28) return;
            int version = (packet[0] >> 4) & 0xF;
            if (version != 4) return; // IPv4 only (DNS route is v4)
            int ihl = (packet[0] & 0xF) * 4;
            if (packet.length < ihl + 8) return;
            int protocol = packet[9] & 0xFF;
            if (protocol != 17) return; // UDP only
            int srcPort = u16(packet, ihl);
            int dstPort = u16(packet, ihl + 2);
            if (dstPort != 53) return;
            int udpLen = u16(packet, ihl + 4);
            int dnsStart = ihl + 8;
            int dnsLen = Math.min(udpLen - 8, packet.length - dnsStart);
            if (dnsLen < 12) return;
            byte[] dns = new byte[dnsLen];
            System.arraycopy(packet, dnsStart, dns, 0, dnsLen);

            String domain = parseQname(dns);
            byte[] srcIp = new byte[4];
            System.arraycopy(packet, 12, srcIp, 0, 4);

            if (domain != null && lists != null
                    && lists.isBlocked(domain)) {
                lists.recordBlocked(domain);
                byte[] response = nxdomain(dns);
                writePacket(srcIp, srcPort, response);
                return;
            }
            byte[] answer = forward(dns);
            if (answer != null) {
                writePacket(srcIp, srcPort, answer);
            }
        } catch (Throwable ignored) {
            // One bad packet never kills the shield.
        }
    }

    private byte[] forward(byte[] dns) {
        DatagramSocket socket = null;
        try {
            String upstream = "1.1.1.1";
            try {
                upstream = lists.store()
                        .getString("upstream", "1.1.1.1");
            } catch (Throwable ignored) { }
            socket = new DatagramSocket();
            protect(socket);
            socket.setSoTimeout(4000);
            InetAddress addr = InetAddress.getByName(upstream);
            socket.send(new DatagramPacket(dns, dns.length, addr, 53));
            byte[] buf = new byte[4096];
            DatagramPacket reply = new DatagramPacket(buf, buf.length);
            socket.receive(reply);
            byte[] out = new byte[reply.getLength()];
            System.arraycopy(buf, 0, out, 0, reply.getLength());
            return out;
        } catch (Throwable t) {
            return null;
        } finally {
            try { if (socket != null) socket.close(); }
            catch (Throwable ignored) { }
        }
    }

    /** Wrap a DNS payload in IPv4/UDP from the fake DNS server. */
    private synchronized void writePacket(byte[] dstIp, int dstPort,
                                          byte[] dns) {
        try {
            if (tunnel == null) return;
            int total = 20 + 8 + dns.length;
            byte[] p = new byte[total];
            p[0] = 0x45;
            p[2] = (byte) (total >> 8);
            p[3] = (byte) total;
            p[4] = 0x1C; p[5] = 0x46; // id
            p[8] = 64;                // TTL
            p[9] = 17;                // UDP
            byte[] src = InetAddress.getByName(DNS_ADDRESS).getAddress();
            System.arraycopy(src, 0, p, 12, 4);
            System.arraycopy(dstIp, 0, p, 16, 4);
            int csum = ipChecksum(p, 20);
            p[10] = (byte) (csum >> 8);
            p[11] = (byte) csum;
            p[20] = 0; p[21] = 53;   // src port 53
            p[22] = (byte) (dstPort >> 8);
            p[23] = (byte) dstPort;
            int udpLen = 8 + dns.length;
            p[24] = (byte) (udpLen >> 8);
            p[25] = (byte) udpLen;
            // UDP checksum 0 = not computed (valid for IPv4).
            System.arraycopy(dns, 0, p, 28, dns.length);
            if (tunnelOut != null) tunnelOut.write(p);
        } catch (Throwable ignored) {
        }
    }

    private static int ipChecksum(byte[] p, int len) {
        long sum = 0;
        for (int i = 0; i < len; i += 2) {
            sum += ((p[i] & 0xFF) << 8) | (p[i + 1] & 0xFF);
        }
        while ((sum >> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return (int) (~sum & 0xFFFF);
    }

    private static int u16(byte[] p, int off) {
        return ((p[off] & 0xFF) << 8) | (p[off + 1] & 0xFF);
    }

    /** Extract the queried domain from a DNS question, or null. */
    static String parseQname(byte[] dns) {
        try {
            if (dns.length < 13) return null;
            int qd = u16(dns, 4);
            if (qd < 1) return null;
            StringBuilder sb = new StringBuilder();
            int i = 12;
            while (i < dns.length) {
                int labelLen = dns[i] & 0xFF;
                if (labelLen == 0) break;
                if ((labelLen & 0xC0) != 0) return null; // pointer
                i++;
                if (i + labelLen > dns.length) return null;
                if (sb.length() > 0) sb.append('.');
                sb.append(new String(dns, i, labelLen,
                        java.nio.charset.StandardCharsets.US_ASCII));
                i += labelLen;
            }
            String d = sb.toString().toLowerCase();
            return d.isEmpty() ? null : d;
        } catch (Throwable t) {
            return null;
        }
    }

    /** Build an NXDOMAIN response echoing the question. */
    static byte[] nxdomain(byte[] query) {
        // Find end of question section.
        int i = 12;
        while (i < query.length && query[i] != 0) {
            i += (query[i] & 0xFF) + 1;
        }
        int qEnd = Math.min(i + 5, query.length); // 0 + qtype + qclass
        byte[] r = new byte[qEnd];
        System.arraycopy(query, 0, r, 0, qEnd);
        r[2] = (byte) 0x81;
        r[3] = (byte) 0x83; // response, recursion available, NXDOMAIN
        r[6] = 0; r[7] = 0;   // ANCOUNT
        r[8] = 0; r[9] = 0;   // NSCOUNT
        r[10] = 0; r[11] = 0; // ARCOUNT
        return r;
    }
}
