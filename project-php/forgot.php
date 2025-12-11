<?php
include 'connection.php';

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $email = trim($_POST['email']);
    $current_password = trim($_POST['current_password']);
    $new_password = trim($_POST['new_password']);
    $confirm_new_password = trim($_POST['confirm_new_password']);

    if (empty($email) || empty($current_password) || empty($new_password) || empty($confirm_new_password)) {
        echo "<script>alert('All fields are required'); history.back();</script>";
        exit();
    }

    if ($new_password !== $confirm_new_password) {
        echo "<script>alert('New passwords do not match'); history.back();</script>";
        exit();
    }

    $stmt = $conn->prepare("SELECT password FROM users WHERE email=?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $stmt->store_result();
    
    if ($stmt->num_rows == 0) {
        echo "<script>alert('Email not registered'); history.back();</script>";
        exit();
    }

    $stmt->bind_result($hashed_password);
    $stmt->fetch();

    if (!password_verify($current_password, $hashed_password)) {
        echo "<script>alert('Current password incorrect'); history.back();</script>";
        exit();
    }

    $new_hashed = password_hash($new_password, PASSWORD_DEFAULT);
    $update = $conn->prepare("UPDATE users SET password=? WHERE email=?");
    $update->bind_param("ss", $new_hashed, $email);

    if ($update->execute()) {
        echo "<script>alert('Password updated successfully'); window.location='index.html';</script>";
    } else {
        echo "<script>alert('Error updating password'); history.back();</script>";
    }

    $stmt->close();
    $update->close();
    $conn->close();
}
?>
