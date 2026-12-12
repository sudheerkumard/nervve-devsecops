<?php
// ruleid: nervve.php.phpinfo-left-in-code
phpinfo();

function up($dir) {
    // ruleid: nervve.php.upload-moved-under-client-name
    move_uploaded_file($_FILES["f"]["tmp_name"], $dir . $_FILES["f"]["name"]);
    // ok: nervve.php.upload-moved-under-client-name
    move_uploaded_file($_FILES["f"]["tmp_name"], $dir . bin2hex(random_bytes(16)));
}

function ffi($decl, $lib) {
    // ruleid: nervve.php.native-code-bridge
    FFI::cdef($decl, $lib);
    // ok: nervve.php.native-code-bridge
    FFI::cdef("int add(int a, int b);", "/opt/app/libadd.so");
}

function lg($PASSWORD) {
    // ruleid: nervve.php.secret-written-to-log
    error_log("login " . $PASSWORD);
    // ok: nervve.php.secret-written-to-log
    error_log("login ok");
}
