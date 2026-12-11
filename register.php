
<?php
ini_set('session.use_strict_mode', '1');

$isHttps = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';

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
$messageType = "";
$name = "";
$email = "";

// Generate CSRF token
if (empty($_SESSION['register_csrf'])) {
    $_SESSION['register_csrf'] = bin2hex(random_bytes(32));
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $name = trim($_POST['name'] ?? '');
    $email = strtolower(trim($_POST['email'] ?? ''));
    $password = $_POST['password'] ?? '';
    $csrfToken = $_POST['csrf_token'] ?? '';

    // Check CSRF token
    if (
        !is_string($csrfToken) ||
        !hash_equals($_SESSION['register_csrf'], $csrfToken)
    ) {
        $message = "Invalid request. Please refresh the page and try again.";
        $messageType = "error";

    } elseif (
        !is_string($name) ||
        !is_string($email) ||
        !is_string($password)
    ) {
        $message = "Invalid input.";
        $messageType = "error";

    } elseif ($name === "" || $email === "" || $password === "") {
        $message = "Please fill all fields.";
        $messageType = "error";

    } elseif (
        strlen($name) > 100 ||
        preg_match('/[\x00-\x1F\x7F]/', $name)
    ) {
        $message = "Please enter a valid name (maximum 100 characters).";
        $messageType = "error";

    } elseif (
        strlen($email) > 254 ||
        !filter_var($email, FILTER_VALIDATE_EMAIL)
    ) {
        $message = "Please enter a valid email address.";
        $messageType = "error";

    } elseif (strlen($password) < 8 || strlen($password) > 72) {
        $message = "Password must contain at least 8 characters and no more than 72 bytes.";
        $messageType = "error";

    } else {

        try {

            // Check whether email already exists
            $check = mysqli_prepare(
                $conn,
                "SELECT user_id FROM users WHERE email = ?"
            );

            mysqli_stmt_bind_param($check, "s", $email);
            mysqli_stmt_execute($check);
            mysqli_stmt_store_result($check);

            $emailExists = mysqli_stmt_num_rows($check) > 0;

            mysqli_stmt_close($check);

            if ($emailExists) {

                $message = "Email already registered.";
                $messageType = "error";

            } else {

                // Hash password securely
                $hashedPassword = password_hash(
                    $password,
                    PASSWORD_DEFAULT
                );

                // Public registration always creates student accounts
                $role = "student";

                $stmt = mysqli_prepare(
                    $conn,
                    "INSERT INTO users (name, email, password, role)
                     VALUES (?, ?, ?, ?)"
                );

                mysqli_stmt_bind_param(
                    $stmt,
                    "ssss",
                    $name,
                    $email,
                    $hashedPassword,
                    $role
                );

                mysqli_stmt_execute($stmt);
                mysqli_stmt_close($stmt);

                $message = "Registration successful! You can now log in.";
                $messageType = "success";

                // Clear submitted fields after success
                $name = "";
                $email = "";

                // Rotate CSRF token
                $_SESSION['register_csrf'] = bin2hex(random_bytes(32));
            }

        } catch (mysqli_sql_exception $e) {

            // Handle duplicate email database constraint
            if ((int)$e->getCode() === 1062) {
                $message = "Email already registered.";
                $messageType = "error";
            } else {
                error_log("EduLibrary registration database error: " . $e->getMessage());

                $message = "Registration failed. Please try again later.";
                $messageType = "error";
            }

        } catch (Throwable $e) {

            error_log("EduLibrary registration error: " . $e->getMessage());

            $message = "Registration failed. Please try again later.";
            $messageType = "error";
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>EduLibrary Registration</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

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
            max-width: 400px;
            margin: 40px auto;
            background: white;
            padding: 25px;
            border-radius: 12px;
            box-shadow: 0 3px 12px #ccc;
        }

        h2 {
            text-align: center;
            color: #176b45;
        }

        h3 {
            text-align: center;
            color: #333;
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
            outline: 2px solid #176b45;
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
            background: #105334;
        }

        .message {
            text-align: center;
            padding: 10px;
            border-radius: 6px;
        }

        .success {
            color: #176b45;
            background: #e7f5ec;
        }

        .error {
            color: #b42318;
            background: #fdecec;
        }

        .login-link {
            text-align: center;
            margin-top: 18px;
        }

        .login-link a {
            color: #176b45;
            text-decoration: none;
        }
    </style>
</head>

<body>

<div class="container">

    <h2>EduLibrary</h2>
    <h3>Create Student Account</h3>

    <?php if ($message !== ""): ?>
        <p class="message <?php echo htmlspecialchars($messageType); ?>">
            <?php echo htmlspecialchars($message); ?>
        </p>
    <?php endif; ?>

    <form method="POST" action="register.php">

        <input
            type="hidden"
            name="csrf_token"
            value="<?php echo htmlspecialchars($_SESSION['register_csrf']); ?>"
        >

        <input
            type="text"
            name="name"
            placeholder="Enter your full name"
            value="<?php echo htmlspecialchars($name); ?>"
            maxlength="100"
            autocomplete="name"
            required
        >

        <input
            type="email"
            name="email"
            placeholder="Enter your email"
            value="<?php echo htmlspecialchars($email); ?>"
            maxlength="254"
            autocomplete="email"
            required
        >

        <input
            type="password"
            name="password"
            placeholder="Create password (minimum 8 characters)"
            minlength="8"
            maxlength="72"
            autocomplete="new-password"
            required
        >

        <button type="submit">Register</button>

    </form>

    <p class="login-link">
        Already have an account?
        <a href="login.php">Login here</a>
    </p>

</div>

</body>
</html>
