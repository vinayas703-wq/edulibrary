
<?php

$host = "localhost";
$username = "root";
$password = "";
$database = "edulibrary_db";

$conn = mysqli_connect(
    $host,
    $username,
    $password,
    $database
);

if (!$conn) {
    error_log("EduLibrary database connection failed: " . mysqli_connect_error());
    die("Unable to connect to the database. Please try again later.");
}

mysqli_set_charset($conn, "utf8mb4");

?>
