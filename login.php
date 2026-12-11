
<?php

// Session security settings
ini_set('session.use_strict_mode', '1');

$isHttps = (
    isset($_SERVER['HTTPS']) &&
    $_SERVER['HTTPS'] !== 'off'
);

session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax'
]);

session_start();

require_once __DIR__ . '/database.php';

$message = "";

// Generate CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Handle login
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $csrf_token = $_POST['csrf_token'] ?? '';

    if (
        !is_string($csrf_token) ||
        !hash_equals($_SESSION['csrf_token'], $csrf_token)
    ) {

        $message = "Invalid request. Please refresh the page.";

    } elseif (
        !is_string($email) ||
        !filter_var($email, FILTER_VALIDATE_EMAIL) ||
        !is_string($password) ||
        $password === ''
    ) {

        $message = "Invalid email or password.";

    } else {

        $stmt = mysqli_prepare(
            $conn,
            "SELECT user_id, name, email, password, role
             FROM users
             WHERE email = ?"
        );

        mysqli_stmt_bind_param($stmt, "s", $email);
        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);
        $user = mysqli_fetch_assoc($result);

        if (
            $user &&
            password_verify($password, $user['password']) &&
            in_array($user['role'], ['student', 'admin'], true)
        ) {

            // Regenerate session ID after successful login
            session_regenerate_id(true);

            $_SESSION['user_id'] = (int)$user['user_id'];
            $_SESSION['name'] = $user['name'];
            $_SESSION['role'] = $user['role'];

            // Generate a new CSRF token
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

            mysqli_stmt_close($stmt);

            if ($user['role'] === 'admin') {
                header("Location: admin/dashboard.php");
                exit();
            }

            header("Location: student/dashboard.php");
            exit();

        } else {

            $message = "Invalid email or password.";

        }

        mysqli_stmt_close($stmt);
    }
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>EduLibrary Login</title>

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            font-family: Arial, sans-serif;
            background: #eef5f0;
            margin: 0;
            padding: 30px 15px;
        }

        .container {
            max-width: 420px;
            width: 100%;
            margin: 50px auto;
            background: white;
            padding: 28px;
            border-radius: 12px;
            box-shadow: 0 3px 12px #ccc;
        }

        h2 {
            text-align: center;
            color: #176b45;
        }

        h3 {
            text-align: center;
        }

        input {
            width: 100%;
            padding: 12px;
            margin: 10px 0;
            border: 1px solid #ccc;
            border-radius: 6px;
            font-size: 15px;
        }

        input:focus {
            outline: none;
            border-color: #176b45;
        }

        button {
            width: 100%;
            padding: 12px;
            margin-top: 10px;
            background: #176b45;
            color: white;
            border: none;
            border-radius: 6px;
            cursor: pointer;
            font-size: 16px;
        }

        button:hover {
            background: #105535;
        }

        .message {
            color: #c0392b;
            text-align: center;
            font-size: 14px;
        }

        .forgot {
            display: block;
            text-align: right;
            margin-top: 5px;
            font-size: 14px;
        }

        .forgot a {
            color: #176b45;
            text-decoration: none;
        }

        .forgot a:hover {
            text-decoration: underline;
        }

        p {
            text-align: center;
        }

        @media (max-width: 480px) {

            .container {
                margin: 20px auto;
                padding: 22px 18px;
            }

        }

    </style>

</head>

<body>

<div class="container">

    <h2>EduLibrary</h2>

    <h3>Login</h3>

    <?php if ($message !== ''): ?>

        <p class="message">
            <?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?>
        </p>

    <?php endif; ?>

    <form method="POST" action="">

        <input
            type="hidden"
            name="csrf_token"
            value="<?php echo htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES, 'UTF-8'); ?>"
        >

        <input
            type="email"
            name="email"
            placeholder="Enter your email"
            autocomplete="username"
            maxlength="254"
            required
        >

        <input
            type="password"
            name="password"
            placeholder="Enter your password"
            autocomplete="current-password"
            required
        >

        <div class="forgot">
            <a href="forgot_password.php">
                Forgot Password?
            </a>
        </div>

        <button type="submit">
            Login
        </button>

    </form>

    <p>
        Don't have an account?
        <a href="register.php">Register here</a>
    </p>

</div>

</body>
</html>
