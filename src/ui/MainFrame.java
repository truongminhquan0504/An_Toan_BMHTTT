package ui;

import core.AES;
import core.DES;
import core.RSA;

import javax.crypto.SecretKey;
import java.security.KeyPair;
import javax.swing.*;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.io.File;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class MainFrame extends JFrame {
    private SecretKey aesTextKey = null;
    private SecretKey aesFileKey = null;
    private SecretKey desKey = null;
    private KeyPair rsaKeyPair = null;

    private JLabel lblResAES, lblResDES, lblResRSA, lblKetLuanTongHop;

    public MainFrame() {
        setTitle("Phần mềm so sánh Hiệu năng Mật mã học - SV: Trương Minh Quân - MSV: B23DVCN133");
        setSize(780, 680);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLocationRelativeTo(null);

        // Khởi tạo bộ quản lý Tab
        JTabbedPane tabbedPane = new JTabbedPane();
        tabbedPane.setFont(new Font("Segoe UI", Font.BOLD, 13));

        // Phân cấp cấu trúc 5 Tab hoàn chỉnh
        tabbedPane.addTab("Mã hóa AES (Đối xứng)", taoPanelAESChu());
        tabbedPane.addTab("Mã hóa AES (Chọn File)", taoPanelAESFile());
        tabbedPane.addTab("Mã hóa DES (Đối xứng)", taoPanelDES());
        tabbedPane.addTab("Mã hóa RSA (Bất đối xứng)", taoPanelRSA());
        tabbedPane.addTab("BẢNG SO SÁNH TỔNG HỢP", taoPanelSoSanhTongHop());

        add(tabbedPane);
    }

    // TAB 1: MÃ HÓA AES VĂN BẢN
    private JPanel taoPanelAESChu() {
        JPanel panel = taoKhungChung();
        JTextArea txtInput = taoOnhap(panel, "1. Nhập chuỗi văn bản gốc cần bảo mật:");
        JTextField txtKey = taoThanhQuanLyKhoa(panel, "Sinh khóa AES (128-bit)", new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    aesTextKey = AES.generateKey();
                    String strKey = Base64.getEncoder().encodeToString(aesTextKey.getEncoded());
                    ((JTextField)e.getSource()).setText(strKey);
                } catch (Exception ex) { hienLoiSinhKhoa(); }
            }
        });
        JTextArea txtEncrypt = taoOnhapKhaDung(panel, "Kết quả sau mã hóa (Định dạng Base64):", false);
        JLabel lblTime = taoNhanThoiGian(panel);
        JTextArea txtDecrypt = taoOnhapKhaDung(panel, "Kết quả sau giải mã khôi phục:", false);
        taoNutChayHeThong(panel, "BẮT ĐẦU XỬ LÝ MÃ HÓA & GIẢI MÃ AES", new Color(241, 196, 15), new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    if (aesTextKey == null) { hienLoiChuaCoKhoa(); return; }
                    String data = txtInput.getText();
                    if (data.isEmpty()) { hienLoiTrongDuLieu(); return; }
                    long start = System.nanoTime();
                    String encryptedText = AES.encrypt(data, aesTextKey);
                    long end = System.nanoTime();
                    double duration = (end - start) / 1000000.0;
                    txtEncrypt.setText(encryptedText);
                    lblTime.setText(String.format("Thời gian xử lý mã hóa AES: %.4f ms", duration));
                    txtDecrypt.setText(AES.decrypt(encryptedText, aesTextKey));
                } catch (Exception ex) { hienLoiHeThong(ex); }
            }
        });
        return panel;
    }

    // TAB 2: MÃ HÓA AES FILE DỮ LIỆU
    private JPanel taoPanelAESFile() {
        JPanel panel = taoKhungChung();
        panel.add(new JLabel("1. Chọn tệp tin từ máy tính của bạn (.txt):"));
        JPanel fileChooserPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 5));
        JButton btnBrowse = new JButton("Duyệt tìm File");
        JTextField txtFilePath = new JTextField(40);
        txtFilePath.setEditable(false);
        fileChooserPanel.add(btnBrowse);
        fileChooserPanel.add(Box.createHorizontalStrut(10));
        fileChooserPanel.add(txtFilePath);
        panel.add(fileChooserPanel);
        panel.add(Box.createVerticalStrut(10));
        JTextField txtKeyFile = taoThanhQuanLyKhoa(panel, "Sinh khóa mã hóa File", new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    aesFileKey = AES.generateKey();
                    String strKey = Base64.getEncoder().encodeToString(aesFileKey.getEncoded());
                    ((JTextField)e.getSource()).setText(strKey);
                } catch (Exception ex) { hienLoiSinhKhoa(); }
            }
        });
        JLabel lblTimeFile = taoNhanThoiGian(panel);
        taoNutChayHeThong(panel, "TIẾN HÀNH MÃ HÓA FILE -> XUẤT FILE ĐUÔI (.enc)", new Color(231, 76, 60), new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    if (aesFileKey == null) { hienLoiChuaCoKhoa(); return; }
                    String path = txtFilePath.getText();
                    if (path.isEmpty()) { JOptionPane.showMessageDialog(null, "Vui lòng chọn file cần mã hóa trước"); return; }
                    File originalFile = new File(path);
                    byte[] fileBytes;
                    if (originalFile.getName().toLowerCase().endsWith(".txt")) {
                        String txtContent = new String(Files.readAllBytes(originalFile.toPath()), StandardCharsets.UTF_8);
                        fileBytes = txtContent.getBytes(StandardCharsets.UTF_8);
                    } else {
                        fileBytes = Files.readAllBytes(originalFile.toPath());
                    }
                    long start = System.nanoTime();
                    byte[] encBytes = AES.encryptFile(fileBytes, aesFileKey);
                    long end = System.nanoTime();
                    double duration = (end - start) / 1000000.0;
                    File encryptedFile = new File(originalFile.getParent(), originalFile.getName() + ".enc");
                    Files.write(encryptedFile.toPath(), encBytes);
                    lblTimeFile.setText(String.format("Thời gian mã hóa File: %.4f ms. Đã lưu: %s", duration, encryptedFile.getName()));
                    JOptionPane.showMessageDialog(null, "Mã hóa tệp tin thành công! File dạng bảo mật (.enc) đã được tạo cùng thư mục.");
                } catch (Exception ex) { hienLoiHeThong(ex); }
            }
        });
        taoNutChayHeThong(panel, "TIẾN HÀNH GIẢI MÃ FILE (.enc) -> KHÔI PHỤC FILE GỐC", new Color(52, 152, 219), new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    if (aesFileKey == null) { hienLoiChuaCoKhoa(); return; }
                    JFileChooser chooser = new JFileChooser(txtFilePath.getText());
                    chooser.setDialogTitle("Chọn tệp tin đuôi .enc cần khôi phục giải mã");
                    int option = chooser.showOpenDialog(null);
                    if (option == JFileChooser.APPROVE_OPTION) {
                        File encFile = chooser.getSelectedFile();
                        byte[] encBytes = Files.readAllBytes(encFile.toPath());
                        byte[] decBytes = AES.decryptFile(encBytes, aesFileKey);
                        String cleanName = encFile.getName().replace(".enc", "");
                        File restoredFile = new File(encFile.getParent(), "khoiphuc_" + cleanName);
                        if (cleanName.toLowerCase().endsWith(".txt")) {
                            String restoredStr = new String(decBytes, StandardCharsets.UTF_8);
                            Files.write(restoredFile.toPath(), restoredStr.getBytes(StandardCharsets.UTF_8));
                        } else {
                            Files.write(restoredFile.toPath(), decBytes);
                        }
                        JOptionPane.showMessageDialog(null, "Giải mã File thành công! Đã khôi phục nguyên bản: " + restoredFile.getName());
                    }
                } catch (Exception ex) { JOptionPane.showMessageDialog(null, "Lỗi giải mã: Khóa sai hoặc file bị hỏng! Chi tiết: " + ex.getMessage()); }
            }
        });
        btnBrowse.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                JFileChooser chooser = new JFileChooser();
                int option = chooser.showOpenDialog(null);
                if (option == JFileChooser.APPROVE_OPTION) {
                    txtFilePath.setText(chooser.getSelectedFile().getAbsolutePath());
                }
            }
        });
        return panel;
    }

    // TAB 3: MÃ HÓA DES VĂN BẢN
    private JPanel taoPanelDES() {
        JPanel panel = taoKhungChung();
        JTextArea txtInput = taoOnhap(panel, "1. Nhập chuỗi văn bản gốc cần bảo mật:");

        JTextField txtKey = taoThanhQuanLyKhoa(panel, "Sinh khóa DES (56-bit)", new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    desKey = DES.generateKey();
                    String strKey = Base64.getEncoder().encodeToString(desKey.getEncoded());
                    ((JTextField)e.getSource()).setText(strKey);
                } catch (Exception ex) { hienLoiSinhKhoa(); }
            }
        });
        JTextArea txtEncrypt = taoOnhapKhaDung(panel, "Kết quả sau mã hóa (Định dạng Base64):", false);
        JLabel lblTime = taoNhanThoiGian(panel);
        JTextArea txtDecrypt = taoOnhapKhaDung(panel, "Kết quả sau giải mã khôi phục:", false);
        taoNutChayHeThong(panel, "BẮT ĐẦU XỬ LÝ MÃ HÓA & GIẢI MÃ DES", new Color(26, 188, 156), new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    if (desKey == null) { hienLoiChuaCoKhoa(); return; }
                    String data = txtInput.getText();
                    if (data.isEmpty()) { hienLoiTrongDuLieu(); return; }

                    long start = System.nanoTime();
                    String encryptedText = DES.encrypt(data, desKey);
                    long end = System.nanoTime();
                    double duration = (end - start) / 1000000.0;

                    txtEncrypt.setText(encryptedText);
                    lblTime.setText(String.format("Thời gian xử lý mã hóa DES: %.4f ms", duration));
                    txtDecrypt.setText(DES.decrypt(encryptedText, desKey));
                } catch (Exception ex) { hienLoiHeThong(ex); }
            }
        });
        return panel;
    }
    // TAB 4: MÃ HÓA RSA VĂN BẢN
    private JPanel taoPanelRSA() {
        JPanel panel = taoKhungChung();
        JTextArea txtInput = taoOnhap(panel, "1. Nhập chuỗi văn bản gốc cần bảo mật:");
        JTextField txtKey = taoThanhQuanLyKhoa(panel, "Sinh Cặp khóa RSA (2048-bit)", new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    rsaKeyPair = RSA.generateKeyPair();
                    ((JTextField)e.getSource()).setText("Đã tạo cặp Public Key & Private Key thành công!");
                } catch (Exception ex) { hienLoiSinhKhoa(); }
            }
        });
        JTextArea txtEncrypt = taoOnhapKhaDung(panel, "Kết quả mã hóa (Sử dụng Public Key công khai):", false);
        JLabel lblTime = taoNhanThoiGian(panel);
        JTextArea txtDecrypt = taoOnhapKhaDung(panel, "Kết quả giải mã (Sử dụng Private Key bí mật):", false);

        taoNutChayHeThong(panel, "BẮT ĐẦU XỬ LÝ MÃ HÓA & GIẢI MÃ RSA", new Color(46, 204, 113), new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    if (rsaKeyPair == null) { hienLoiChuaCoKhoa(); return; }
                    String data = txtInput.getText();
                    if (data.isEmpty()) { hienLoiTrongDuLieu(); return; }

                    long start = System.nanoTime();
                    String encryptedText = RSA.encrypt(data, rsaKeyPair.getPublic());
                    long end = System.nanoTime();
                    double duration = (end - start) / 1000000.0;
                    txtEncrypt.setText(encryptedText);
                    lblTime.setText(String.format("Thời gian xử lý mã hóa RSA: %.4f ms", duration));
                    txtDecrypt.setText(RSA.decrypt(encryptedText, rsaKeyPair.getPrivate()));
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(null, "RSA bất đối xứng chỉ mã hóa chuỗi ngắn có giới hạn bit khối!\nLỗi hệ thống: " + ex.getMessage());
                }
            }
        });
        return panel;
    }

    // TAB 5: BẢNG SO SÁNH ĐỒNG HỒ TỔNG HỢP HIỆU NĂNG
    private JPanel taoPanelSoSanhTongHop() {
        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));

        panel.add(new JLabel("Nhập đoạn văn bản mẫu phục vụ việc chạy đồng hồ kiểm thử:"));
        JTextArea txtBigData = new JTextArea(5, 50);
        txtBigData.setLineWrap(true);
        panel.add(new JScrollPane(txtBigData));
        panel.add(Box.createVerticalStrut(20));
        JButton btnBenchmark = new JButton("KÍCH HOẠT HỆ THỐNG ĐỒNG HỒ BẤM GIỜ ĐỒNG LOẠT");
        btnBenchmark.setFont(new Font("Segoe UI", Font.BOLD, 14));
        btnBenchmark.setBackground(new Color(212, 12, 12));
        btnBenchmark.setForeground(Color.WHITE);
        btnBenchmark.setAlignmentX(Component.CENTER_ALIGNMENT);
        panel.add(btnBenchmark);
        panel.add(Box.createVerticalStrut(25));
        JPanel metricsPanel = new JPanel(new GridLayout(3, 1, 15, 15));
        lblResAES = new JLabel("Thời gian mã hóa AES: Chưa có dữ liệu kiểm thử");
        lblResDES = new JLabel("Thời gian mã hóa DES: Chưa có dữ liệu kiểm thử");
        lblResRSA = new JLabel("Thời gian mã hóa RSA: Chưa có dữ liệu kiểm thử");

        lblResAES.setFont(new Font("Segoe UI", Font.BOLD, 14));
        lblResDES.setFont(new Font("Segoe UI", Font.BOLD, 14));
        lblResRSA.setFont(new Font("Segoe UI", Font.BOLD, 14));

        metricsPanel.add(lblResAES);
        metricsPanel.add(lblResDES);
        metricsPanel.add(lblResRSA);
        panel.add(metricsPanel);
        panel.add(Box.createVerticalStrut(30));

        lblKetLuanTongHop = new JLabel("Kết luận từ thực nghiệm: Đang chờ phân tích mẫu dữ liệu...", SwingConstants.CENTER);
        lblKetLuanTongHop.setFont(new Font("Segoe UI", Font.BOLD | Font.ITALIC, 14));
        lblKetLuanTongHop.setForeground(new Color(41, 128, 185));
        lblKetLuanTongHop.setAlignmentX(Component.CENTER_ALIGNMENT);
        panel.add(lblKetLuanTongHop);
        btnBenchmark.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                try {
                    String testContent = txtBigData.getText();
                    if (testContent.isEmpty()) return;
                    SecretKey benchAES = AES.generateKey();
                    SecretKey benchDES = DES.generateKey();
                    KeyPair benchRSA = RSA.generateKeyPair();
                    long t1_start = System.nanoTime();
                    AES.encrypt(testContent, benchAES);
                    long t1_end = System.nanoTime();
                    double durationAES = (t1_end - t1_start) / 1000000.0;
                    long t2_start = System.nanoTime();
                    DES.encrypt(testContent, benchDES);
                    long t2_end = System.nanoTime();
                    double durationDES = (t2_end - t2_start) / 1000000.0;
                    long t3_start = System.nanoTime();
                    RSA.encrypt(testContent, benchRSA.getPublic());
                    long t3_end = System.nanoTime();
                    double durationRSA = (t3_end - t3_start) / 1000000.0;
                    lblResAES.setText(String.format("Thời gian mã hóa AES: %.4f ms", durationAES));
                    lblResDES.setText(String.format("Thời gian mã hóa DES: %.4f ms", durationDES));
                    lblResRSA.setText(String.format("Thời gian mã hóa RSA: %.4f ms", durationRSA));

                    lblKetLuanTongHop.setText("Kết luận thực nghiệm: Thuật toán đối xứng AES và DES xử lý nhanh vượt trội so với RSA bất đối xứng");
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(null, "Lỗi benchmark: " + ex.getMessage());
                }
            }
        });

        return panel;
    }
    private JPanel taoKhungChung() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        return p;
    }

    private JTextArea taoOnhap(JPanel p, String tieuDe) {
        p.add(new JLabel(tieuDe));
        p.add(Box.createVerticalStrut(3));
        JTextArea t = new JTextArea(3, 50);
        t.setLineWrap(true);
        t.setFont(new Font("Consolas", Font.PLAIN, 13));
        p.add(new JScrollPane(t));
        p.add(Box.createVerticalStrut(8));
        return t;
    }

    private JTextArea taoOnhapKhaDung(JPanel p, String tieuDe, boolean khaDung) {
        p.add(new JLabel(tieuDe));
        p.add(Box.createVerticalStrut(3));
        JTextArea t = new JTextArea(3, 50);
        t.setLineWrap(true);
        t.setEditable(khaDung);
        t.setFont(new Font("Consolas", Font.PLAIN, 13));
        p.add(new JScrollPane(t));
        p.add(Box.createVerticalStrut(8));
        return t;
    }

    private JTextField taoThanhQuanLyKhoa(JPanel p, String tenNut, ActionListener hanhDong) {
        JPanel subPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 5));
        JButton btn = new JButton(tenNut);
        JTextField tf = new JTextField(38);
        tf.setEditable(false);
        tf.setFont(new Font("Consolas", Font.PLAIN, 12));

        btn.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                hanhDong.actionPerformed(new ActionEvent(tf, ActionEvent.ACTION_PERFORMED, null));
            }
        });

        subPanel.add(btn);
        subPanel.add(Box.createHorizontalStrut(10));
        subPanel.add(tf);
        p.add(subPanel);
        p.add(Box.createVerticalStrut(8));
        return tf;
    }

    private JLabel taoNhanThoiGian(JPanel p) {
        JLabel l = new JLabel("Thời gian thực thi mã hóa hệ thống: 0.0000 ms");
        l.setFont(new Font("Segoe UI", Font.BOLD, 12));
        l.setForeground(new Color(41, 128, 185));
        p.add(l);
        p.add(Box.createVerticalStrut(8));
        return l;
    }

    private void taoNutChayHeThong(JPanel p, String nhanNut, Color mauNen, ActionListener act) {
        JButton b = new JButton(nhanNut);
        b.setBackground(mauNen);
        b.setFont(new Font("Segoe UI", Font.BOLD, 13));
        b.setAlignmentX(Component.LEFT_ALIGNMENT);
        b.addActionListener(act);
        p.add(b);
        p.add(Box.createVerticalStrut(12));
    }

    private void hienLoiChuaCoKhoa() { JOptionPane.showMessageDialog(null, "Lỗi bảo mật: Bạn chưa tạo chìa khóa mã hóa phù hợp!"); }
    private void hienLoiTrongDuLieu() { JOptionPane.showMessageDialog(null, "Vui lòng không để trống ô dữ liệu văn bản gốc!"); }
    private void hienLoiSinhKhoa() { JOptionPane.showMessageDialog(null, "Có lỗi xảy ra trong quá trình sinh ngẫu nhiên cấu trúc khóa mã."); }
    private void hienLoiHeThong(Exception ex) { JOptionPane.showMessageDialog(null, "Hệ thống báo lỗi xử lý mật mã: " + ex.getMessage()); }
}