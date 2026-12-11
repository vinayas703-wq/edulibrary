
<?php
session_start();

require_once __DIR__ . '/database.php';

header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');
header('Referrer-Policy: no-referrer');

$message = "";
$resetValid = false;
$resetSuccess = false;
$reset = null;

// Generate CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Get token from URL or form
$token = $_SERVER['REQUEST_METHOD'] === 'POST'
    ? ($_POST['token'] ?? '')
    : ($_GET['token'] ?? '');

$token = is_string($token) ? $token : '';

// Validate token format
if (!preg_match('/^[a-f0-9]{64}$/', $token)) {

    $message = "Invalid or missing password reset link.";

} else {

    // Hash token before database lookup
    $tokenHash = hash('sha256', $token);

    $stmt = mysqli_prepare(
        $conn,
        "SELECT id, user_id, expires_at
         FROM password_resets
         WHERE token_hash = ?
         LIMIT 1"
    );

    if ($stmt) {

        mysqli_stmt_bind_param($stmt, "s", $tokenHash);
        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);
        $reset = mysqli_fetch_assoc($result);

        mysqli_stmt_close($stmt);
    }

    if (!is_array($reset)) {

        $message = "This password reset link is invalid or has already been used.";

    } elseif (strtotime($reset['expires_at']) <= time()) {

        // Delete expired token
        $deleteStmt = mysqli_prepare(
            $conn,
            "DELETE FROM password_resets WHERE id = ?"
        );

        if ($deleteStmt) {

            mysqli_stmt_bind_param(
                $deleteStmt,
                "i",
                $reset['id']
            );

            mysqli_stmt_execute($deleteStmt);
            mysqli_stmt_close($deleteStmt);
        }

        $reset = null;

        $message = "This password reset link has expired. Please request a new one.";

    } else {

        $resetValid = true;
    }
}

// Process password reset form
if (
    $_SERVER['REQUEST_METHOD'] === 'POST' &&
    $resetValid &&
    is_array($reset)
) {

    $csrfToken = $_POST['csrf_token'] ?? '';

    if (
        !is_string($csrfToken) ||
        !hash_equals($_SESSION['csrf_token'], $csrfToken)
    ) {

        $message = "Invalid request. Please refresh the page.";

    } else {

        $password = $_POST['password'] ?? '';
        $confirmPassword = $_POST['confirm_password'] ?? '';

        if (!is_string($password) || !is_string($confirmPassword)) {

            $message = "Invalid password input.";

        } elseif (strlen($password) < 8) {

            $message = "Password must contain at least 8 characters.";

        } elseif (strlen($password) > 4096) {

            $message = "Password is too long.";

        } elseif ($password !== $confirmPassword) {

            $message = "Passwords do not match.";

        } else {

            // Hash new password
            $hashedPassword = password_hash(
                $password,
                PASSWORD_DEFAULT
            );

            // Update password and delete reset tokens
            mysqli_begin_transaction($conn);

            try {

                // Update user password
                $updateStmt = mysqli_prepare(
                    $conn,
                    "UPDATE users
                     SET password = ?
                     WHERE user_id = ?"
                );

                if (!$updateStmt) {
                    throw new Exception("Password update preparation failed.");
                }

                mysqli_stmt_bind_param(
                    $updateStmt,
                    "si",
                    $hashedPassword,
                    $reset['user_id']
                );

                if (!mysqli_stmt_execute($updateStmt)) {
                    throw new Exception("Password update failed.");
                }

                if (mysqli_stmt_affected_rows($updateStmt) < 1) {
                    throw new Exception("User account was not updated.");
                }

                mysqli_stmt_close($updateStmt);

                // Delete all reset tokens for this user
                $deleteStmt = mysqli_prepare(
                    $conn,
                    "DELETE FROM password_resets
                     WHERE user_id = ?"
                );

                if (!$deleteStmt) {
                    throw new Exception("Token deletion preparation failed.");
                }

                mysqli_stmt_bind_param(
                    $deleteStmt,
                    "i",
                    $reset['user_id']
                );

                if (!mysqli_stmt_execute($deleteStmt)) {
                    throw new Exception("Token deletion failed.");
                }

                mysqli_stmt_close($deleteStmt);

                // Commit database changes
                mysqli_commit($conn);

                $resetSuccess = true;
                $resetValid = false;
                $reset = null;

                $message = "Your password has been changed successfully. You can now log in.";

                // Rotate CSRF token
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

            } catch (Throwable $e) {

                mysqli_rollback($conn);

                $message = "Unable to reset your password. Please try again.";

                error_log(
                    "EduLibrary password reset error: " .
                    $e->getMessage()
                );
            }
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>Reset Password - EduLibrary</title>

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
            background: #f4f8f5;
            font-family: Arial, sans-serif;
        }

        .container {
            width: 100%;
            max-width: 420px;
            background: white;
            padding: 35px;
            border-radius: 14px;
            box-shadow: 0 5px 25px rgba(0,0,0,0.08);
        }

        h2 {
            text-align: center;
            color: #087f5b;
            margin-top: 0;
        }

        p {
            text-align: center;
            color: #666;
            line-height: 1.6;
        }

        label {
            display: block;
            margin-top: 18px;
            margin-bottom: 8px;
            font-weight: bold;
        }

        input {
            width: 100%;
            padding: 13px;
            border: 1px solid #ccc;
            border-radius: 7px;
            font-size: 15px;
        }

        button {
            width: 100%;
            margin-top: 22px;
            padding: 13px;
            border: none;
            border-radius: 7px;
            background: #087f5b;
            color: white;
            font-size: 16px;
            cursor: pointer;
        }

        button:hover {
            background: #066849;
        }

        .message {
            margin-top: 18px;
            padding: 13px;
            background: #e8f5e9;
            color: #087f5b;
            border-radius: 7px;
            font-size: 14px;
            line-height: 1.5;
            overflow-wrap: anywhere;
        }

        .error {
            background: #ffebee;
            color: #b71c1c;
        }

        .back {
            display: block;
            text-align: center;
            margin-top: 20px;
            color: #087f5b;
            text-decoration: none;
        }

    </style>

</head>

<body>

<div class="container">

    <?php if ($resetSuccess): ?>

        <h2>Password Changed!</h2>

    <?php elseif ($resetValid): ?>

        <h2>Reset Password</h2>

        <p>Enter your new password below.</p>

        <form method="POST">

            <input
                type="hidden"
                name="token"
                value="<?php echo htmlspecialchars(
                    $token,
                    ENT_QUOTES,
                    'UTF-8'
                ); ?>"
            >

            <input
                type="hidden"
                name="csrf_token"
                value="<?php echo htmlspecialchars(
                    $_SESSION['csrf_token'],
                    ENT_QUOTES,
                    'UTF-8'
                ); ?>"
            >

            <label for="password">New Password</label>

            <input
                type="password"
                id="password"
                name="password"
                placeholder="Enter new password"
                minlength="8"
                maxlength="4096"
                autocomplete="new-password"
                required
            >

            <label for="confirm_password">Confirm Password</label>

            <input
                type="password"
                id="confirm_password"
                name="confirm_password"
                placeholder="Confirm new password"
                minlength="8"
                maxlength="4096"
                autocomplete="new-password"
                required
            >

            <button type="submit">
                Change Password
            </button>

        </form>

    <?php else: ?>

        <h2>Password Reset</h2>

    <?php endif; ?>

    <?php if ($message !== ""): ?>

        <div class="message <?php
            echo (!$resetValid && !$resetSuccess) ? 'error' : '';
        ?>">

            <?php
            echo htmlspecialchars(
                $message,
                ENT_QUOTES,
                'UTF-8'
            );
            ?>

        </div>

    <?php endif; ?>

    <a href="login.php" class="back">
        Back to Login
    </a>

</div>

</body>
</html>
