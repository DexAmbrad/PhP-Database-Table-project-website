<?php
session_start();
include 'connection.php';

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $email = trim($_POST['email']);
    $password = trim($_POST['password']);

    if (empty($email) || empty($password)) {
        echo "<script>alert('All fields are required'); history.back();</script>";
        exit();
    }

    $stmt = $conn->prepare("SELECT id, password FROM users WHERE email=?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $stmt->store_result();
    
    if ($stmt->num_rows == 0) {
        echo "<script>alert('Email not registered'); history.back();</script>";
        exit();
    }

    $stmt->bind_result($id, $hashed_password);
    $stmt->fetch();

    if (password_verify($password, $hashed_password)) {
    $_SESSION['user_id'] = $id;
    $_SESSION['email'] = $email;
    echo "<script>alert('Login successful!'); window.location='index.html';</script>";
} else {
    echo "<script>alert('Incorrect password'); history.back();</script>";
}


    $stmt->close();
    $conn->close();
}
?>
