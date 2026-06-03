package com.example;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import javax.xml.parsers.DocumentBuilderFactory;

/** Intentionally vulnerable Java code for scanner demos only. Do not deploy. */
public class VulnerableController {
    private static final String PASSWORD = "demo_password_12345";

    public Process runShell(String command) throws Exception {
        return new ProcessBuilder("sh", "-c", command).start();
    }

    public ResultSet findUser(Connection connection, String name) throws Exception {
        Statement statement = connection.createStatement();
        return statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    public byte[] readFile(String fileName) throws Exception {
        File file = new File("/var/app/uploads/" + fileName);
        try (FileInputStream in = new FileInputStream(file)) {
            return in.readAllBytes();
        }
    }

    public Object deserialize(InputStream input) throws Exception {
        ObjectInputStream objectInputStream = new ObjectInputStream(input);
        return objectInputStream.readObject();
    }

    public String md5Password(String password) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return java.util.HexFormat.of().formatHex(digest.digest(password.getBytes()));
    }

    public int token() {
        return new Random().nextInt(999999);
    }

    public DocumentBuilderFactory xmlFactory() {
        return DocumentBuilderFactory.newInstance();
    }

    public void unzip(InputStream zipStream, String outputDir) throws Exception {
        ZipInputStream zis = new ZipInputStream(zipStream);
        ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            File target = new File(outputDir, entry.getName());
            target.getParentFile().mkdirs();
        }
    }
}
