package id.rfm;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ActivityNotFoundException;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** Hanya tampilan. Semua operasi file dan kriptografi ada di Rust. */
public class MainActivity extends Activity {
    private static final class Item {
        boolean dir;
        long size;
        long time;
        String kind;
        String path;

        String name() {
            return new File(path).getName();
        }
    }

    private interface Job {
        byte[] run() throws Exception;
    }

    private interface Done {
        void ok(byte[] data);
    }

    private final List<Item> items = new ArrayList<Item>();
    private File root;
    private File current;
    private boolean scanMode;
    private int listing;
    private String clipPath;
    private boolean clipMove;

    private TextView title;
    private TextView message;
    private Button permissionButton;
    private Button pasteButton;
    private BaseAdapter adapter;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        root = Environment.getExternalStorageDirectory();
        current = root;

        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setFitsSystemWindows(true);
        int pad = dp(12);

        title = new TextView(this);
        title.setTextSize(16);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setPadding(pad, pad, pad, pad);
        page.addView(title);

        LinearLayout bar = new LinearLayout(this);
        addButton(bar, "⬆ Naik", new Runnable() {
            public void run() {
                goUp();
            }
        });
        addButton(bar, "+ Folder", () -> newFolder());
        addButton(bar, "🔒 Terenkripsi", () -> scan());
        pasteButton = addButton(bar, "Tempel", () -> paste());
        addButton(bar, "⟳", () -> refresh());
        HorizontalScrollView scroller = new HorizontalScrollView(this);
        scroller.addView(bar);
        page.addView(scroller);

        message = new TextView(this);
        message.setPadding(pad, pad, pad, pad);
        page.addView(message);

        permissionButton = new Button(this);
        permissionButton.setText("Izinkan akses file");
        permissionButton.setOnClickListener(v -> askAccess());
        page.addView(permissionButton);

        adapter = new BaseAdapter() {
            public int getCount() {
                return items.size();
            }

            public Object getItem(int position) {
                return items.get(position);
            }

            public long getItemId(int position) {
                return position;
            }

            public View getView(int position, View reuse, ViewGroup parent) {
                View row = reuse != null ? reuse
                        : getLayoutInflater().inflate(android.R.layout.simple_list_item_2, parent, false);
                Item item = items.get(position);
                String icon = item.dir ? "📁 " : item.kind.length() > 0 ? "🔒 " : "📄 ";
                ((TextView) row.findViewById(android.R.id.text1)).setText(icon + item.name());
                String detail = item.dir ? date(item.time) : size(item.size) + " • " + date(item.time);
                if (item.kind.length() > 0) detail += " • " + item.kind;
                if (scanMode) detail += "\n" + new File(item.path).getParent();
                ((TextView) row.findViewById(android.R.id.text2)).setText(detail);
                return row;
            }
        };
        ListView list = new ListView(this);
        list.setAdapter(adapter);
        list.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                open(items.get(position));
            }
        });
        list.setOnItemLongClickListener(new AdapterView.OnItemLongClickListener() {
            public boolean onItemLongClick(AdapterView<?> parent, View view, int position, long id) {
                menu(items.get(position));
                return true;
            }
        });
        page.addView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        setContentView(page);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!scanMode) refresh();
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        refresh();
    }

    @Override
    public void onBackPressed() {
        if (scanMode) {
            refresh();
        } else if (!current.equals(root)) {
            goUp();
        } else {
            super.onBackPressed();
        }
    }

    // ---------- izin ----------

    private boolean hasAccess() {
        if (Build.VERSION.SDK_INT >= 30) return Environment.isExternalStorageManager();
        return checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void askAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + getPackageName())));
            } catch (ActivityNotFoundException e) {
                startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
            }
        } else {
            requestPermissions(new String[] {Manifest.permission.WRITE_EXTERNAL_STORAGE}, 1);
        }
    }

    // ---------- navigasi ----------

    private void refresh() {
        scanMode = false;
        boolean allowed = hasAccess();
        permissionButton.setVisibility(allowed ? View.GONE : View.VISIBLE);
        pasteButton.setEnabled(clipPath != null);
        title.setText(current.getAbsolutePath());
        if (!allowed) {
            show(new byte[0]);
            message("Aplikasi butuh izin untuk mengelola file.");
            return;
        }
        // Di thread lain: folder berisi ribuan file tidak boleh membekukan layar.
        final int turn = ++listing;
        final String folder = current.getAbsolutePath();
        show(new byte[0]);
        message("Memuat…");
        new Thread(() -> {
            byte[] data = new byte[0];
            String error = null;
            try {
                data = Core.run("list", folder);
            } catch (Exception e) {
                error = e.getMessage();
            }
            final byte[] result = data;
            final String failure = error;
            runOnUiThread(() -> {
                if (turn != listing || isDestroyed()) return; // sudah pindah folder
                show(result);
                if (failure != null) message("Tidak bisa membuka folder: " + failure);
                else message(items.isEmpty() ? "Folder kosong" : null);
            });
        }).start();
    }

    private void goUp() {
        if (!scanMode && !current.equals(root) && current.getParentFile() != null) {
            current = current.getParentFile();
        }
        refresh();
    }

    private void scan() {
        if (!hasAccess()) return;
        final String folder = current.getAbsolutePath();
        work(() -> Core.run("scan", folder), data -> {
            listing++; // buang hasil daftar folder yang masih berjalan
            scanMode = true;
            show(data);
            title.setText("File terenkripsi di " + folder);
            message(items.isEmpty() ? "Tidak ada file terenkripsi" : items.size() + " file ditemukan");
        });
    }

    private void show(byte[] data) {
        items.clear();
        String[] f = new String(data, StandardCharsets.UTF_8).split("\0", -1);
        for (int i = 0; i + 4 < f.length; i += 5) {
            Item item = new Item();
            item.dir = f[i].equals("1");
            item.size = Long.parseLong(f[i + 1]);
            item.time = Long.parseLong(f[i + 2]);
            item.kind = f[i + 3];
            item.path = f[i + 4];
            items.add(item);
        }
        adapter.notifyDataSetChanged();
    }

    // ---------- membuka file ----------

    private void open(final Item item) {
        if (item.dir) {
            current = new File(item.path);
            refresh();
        } else if (item.kind.equals("RFM") || item.kind.equals("OpenSSL")) {
            askText("Password untuk " + item.name(), "", true, password ->
                    work(() -> Core.run("decrypt", item.path, password),
                            data -> view(item.name() + " (terdekripsi)", data, false)));
        } else if (item.kind.length() > 0) {
            new AlertDialog.Builder(this)
                    .setTitle(item.name())
                    .setMessage("Terdeteksi terenkripsi: " + item.kind
                            + ".\nJenis ini belum bisa didekripsi di aplikasi ini.")
                    .setPositiveButton("Lihat isi mentah", (d, w) -> preview(item))
                    .setNegativeButton("Tutup", null)
                    .show();
        } else {
            preview(item);
        }
    }

    private void preview(final Item item) {
        work(() -> Core.run("read", item.path),
                data -> view(item.name(), data, data.length < item.size));
    }

    /** Menampilkan gambar, teks, atau hex langsung dari memori. */
    private void view(String name, byte[] data, boolean truncated) {
        View content = imageView(data);
        if (content == null) {
            TextView text = new TextView(this);
            text.setPadding(dp(12), dp(12), dp(12), dp(12));
            text.setTextIsSelectable(true);
            String decoded = asText(data);
            if (decoded != null) {
                boolean cut = truncated || data.length > 200000;
                text.setText(cut ? decoded + "\n\n… (dipotong)" : decoded);
            } else {
                text.setTypeface(Typeface.MONOSPACE);
                text.setTextSize(11);
                text.setText(hex(data));
            }
            content = text;
        }
        final Dialog dialog = new Dialog(this, android.R.style.Theme_Material_Light_NoActionBar);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setFitsSystemWindows(true);
        addButton(page, "✕ Tutup  " + name, () -> dialog.dismiss());
        ScrollView scroll = new ScrollView(this);
        scroll.addView(content);
        page.addView(scroll);
        dialog.setContentView(page);
        dialog.show();
    }

    private View imageView(byte[] data) {
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inJustDecodeBounds = true;
        BitmapFactory.decodeByteArray(data, 0, data.length, options);
        if (options.outWidth <= 0 || options.outHeight <= 0) return null;
        options.inSampleSize = 1;
        while (Math.max(options.outWidth, options.outHeight) / options.inSampleSize > 2048) {
            options.inSampleSize *= 2;
        }
        options.inJustDecodeBounds = false;
        Bitmap bitmap = BitmapFactory.decodeByteArray(data, 0, data.length, options);
        if (bitmap == null) return null;
        ImageView image = new ImageView(this);
        image.setAdjustViewBounds(true);
        image.setImageBitmap(bitmap);
        return image;
    }

    private static String asText(byte[] data) {
        int n = Math.min(data.length, 200000);
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder();
        CharBuffer out = CharBuffer.allocate(n + 1);
        CoderResult result = decoder.decode(ByteBuffer.wrap(data, 0, n), out, n == data.length);
        if (result.isError()) return null;
        out.flip();
        String text = out.toString();
        return text.indexOf('\0') >= 0 ? null : text;
    }

    private static String hex(byte[] data) {
        StringBuilder out = new StringBuilder();
        int n = Math.min(data.length, 4096);
        for (int i = 0; i < n; i += 8) {
            out.append(String.format(Locale.US, "%06x  ", i));
            StringBuilder ascii = new StringBuilder();
            for (int j = i; j < i + 8; j++) {
                if (j < n) {
                    int b = data[j] & 0xff;
                    out.append(String.format(Locale.US, "%02x ", b));
                    ascii.append(b >= 32 && b < 127 ? (char) b : '.');
                } else {
                    out.append("   ");
                }
            }
            out.append(' ').append(ascii).append('\n');
        }
        if (data.length > n) out.append("… (hanya 4 KB pertama)");
        return out.toString();
    }

    // ---------- operasi ----------

    private void menu(final Item item) {
        final String[] actions = item.dir
                ? new String[] {"Ganti nama", "Salin", "Pindahkan", "Info", "Hapus"}
                : new String[] {"Ganti nama", "Salin", "Pindahkan", "Info", "Hapus", "Enkripsi"};
        new AlertDialog.Builder(this)
                .setTitle(item.name())
                .setItems(actions, new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int which) {
                        String action = actions[which];
                        if (action.equals("Ganti nama")) rename(item);
                        else if (action.equals("Salin")) clip(item, false);
                        else if (action.equals("Pindahkan")) clip(item, true);
                        else if (action.equals("Info")) info(item);
                        else if (action.equals("Hapus")) confirmDelete(item);
                        else encrypt(item);
                    }
                })
                .show();
    }

    private void newFolder() {
        if (scanMode || !hasAccess()) return;
        askText("Nama folder baru", "", false, name ->
                change(() -> Core.run("mkdir", current.getAbsolutePath(), name)));
    }

    private void rename(final Item item) {
        askText("Ganti nama", item.name(), false, name ->
                change(() -> Core.run("rename", item.path, name)));
    }

    private void clip(Item item, boolean move) {
        clipPath = item.path;
        clipMove = move;
        pasteButton.setEnabled(true);
        toast("Buka folder tujuan, lalu tekan Tempel");
    }

    private void paste() {
        if (clipPath == null || scanMode || !hasAccess()) return;
        final String from = clipPath;
        final String into = current.getAbsolutePath();
        final String op = clipMove ? "move" : "copy";
        work(() -> Core.run(op, from, into), data -> {
            if (op.equals("move")) clipPath = null;
            refresh();
        });
    }

    private void info(Item item) {
        new AlertDialog.Builder(this)
                .setTitle(item.name())
                .setMessage("Lokasi: " + item.path
                        + (item.dir ? "" : "\nUkuran: " + size(item.size))
                        + "\nDiubah: " + date(item.time)
                        + "\nEnkripsi: " + (item.kind.length() > 0 ? item.kind : "tidak terdeteksi"))
                .setPositiveButton("Tutup", null)
                .show();
    }

    private void confirmDelete(final Item item) {
        new AlertDialog.Builder(this)
                .setTitle("Hapus permanen?")
                .setMessage(item.name() + (item.dir ? " beserta semua isinya" : ""))
                .setPositiveButton("Hapus", (d, w) -> change(() -> Core.run("delete", item.path)))
                .setNegativeButton("Batal", null)
                .show();
    }

    private void encrypt(final Item item) {
        askText("Password baru (min. 6 karakter)", "", true, first ->
                askText("Ulangi password", "", true, second -> {
                    if (!first.equals(second)) {
                        toast("Password tidak sama");
                        return;
                    }
                    work(() -> Core.run("encrypt", item.path, first), data -> {
                        toast("Dibuat file .rfm. File asli masih ada.");
                        refresh();
                    });
                }));
    }

    // ---------- bantuan ----------

    private interface Text {
        void ok(String value);
    }

    private void askText(String heading, String initial, boolean password, final Text done) {
        final EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setText(initial);
        if (password) {
            input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        }
        new AlertDialog.Builder(this)
                .setTitle(heading)
                .setView(input)
                .setPositiveButton("OK", (d, w) -> done.ok(input.getText().toString()))
                .setNegativeButton("Batal", null)
                .show();
    }

    private void change(Job job) {
        work(job, data -> refresh());
    }

    /** Jalankan di thread lain agar layar tidak macet. */
    private void work(final Job job, final Done done) {
        final AlertDialog wait = new AlertDialog.Builder(this)
                .setMessage("Memproses…")
                .setCancelable(false)
                .show();
        new Thread(() -> {
            byte[] data = null;
            String error = null;
            try {
                data = job.run();
            } catch (Exception e) {
                error = String.valueOf(e.getMessage());
            } catch (OutOfMemoryError e) {
                error = "Memori tidak cukup";
            }
            final byte[] result = data;
            final String failure = error;
            runOnUiThread(() -> {
                if (isDestroyed()) return;
                wait.dismiss();
                if (failure != null) {
                    new AlertDialog.Builder(this)
                            .setTitle("Gagal")
                            .setMessage(failure)
                            .setPositiveButton("OK", null)
                            .show();
                } else {
                    done.ok(result);
                }
            });
        }).start();
    }

    private Button addButton(LinearLayout parent, String label, final Runnable action) {
        Button button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        button.setOnClickListener(v -> action.run());
        parent.addView(button);
        return button;
    }

    private void message(String text) {
        message.setText(text == null ? "" : text);
        message.setVisibility(text == null ? View.GONE : View.VISIBLE);
    }

    private void toast(String text) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show();
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density);
    }

    private static String size(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024) return String.format(Locale.US, "%.1f MB", bytes / 1048576.0);
        return String.format(Locale.US, "%.2f GB", bytes / 1073741824.0);
    }

    private static String date(long seconds) {
        return new SimpleDateFormat("dd MMM yyyy HH:mm", Locale.getDefault()).format(new Date(seconds * 1000));
    }
}
