<?php

require_once 'C:/xampp/private/smtp_config.php';

if (
    defined('SMTP_HOST') &&
    defined('SMTP_PORT') &&
    defined('SMTP_USERNAME')
) {
    echo "SMTP configuration loaded successfully!";
} else {
    echo "SMTP configuration not loaded.";
}

?>