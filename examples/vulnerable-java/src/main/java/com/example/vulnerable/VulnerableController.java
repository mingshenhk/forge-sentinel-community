package com.example.vulnerable;

import java.io.FileInputStream;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.Statement;
import java.util.Random;

// Intentionally vulnerable Java code for scanner demos only. Do not deploy.
public class VulnerableController {
    private static final String DB_PASSWORD = "demo_password_12345";

    public String ping(String host) throws Exception {
        Process process = Runtime.getRuntime().exec("ping -c 1 " + host);
        return new String(process.getInputStream().readAllBytes());
    }

    public void findUser(Connection connection, String name) throws Exception {
        Statement statement = connection.createStatement();
        statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    public byte[] readUpload(String fileName) throws Exception {
        return new FileInputStream("/var/app/uploads/" + fileName).readAllBytes();
    }

    public Object deserialize(FileInputStream input) throws Exception {
        return new ObjectInputStream(input).readObject();
    }

    public byte[] weakHash(String password) throws Exception {
        return MessageDigest.getInstance("MD5").digest(password.getBytes());
    }

    public int token() {
        return new Random().nextInt(999999);
    }
}
