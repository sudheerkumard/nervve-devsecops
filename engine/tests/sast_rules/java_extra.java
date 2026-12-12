import java.io.File;
import java.nio.file.Files;
import java.nio.file.Paths;
import javax.crypto.spec.PBEKeySpec;

class Extra {
    void kdf(char[] pw, byte[] salt) {
        // ruleid: nervve.java.pbkdf2-low-iterations
        new PBEKeySpec(pw, salt, 1000, 256);
        // ruleid: nervve.java.pbkdf2-low-iterations
        new PBEKeySpec(pw, salt, 65536, 256);
        // ok: nervve.java.pbkdf2-low-iterations
        new PBEKeySpec(pw, salt, 600000, 256);
    }

    void alloc(javax.servlet.http.HttpServletRequest req) {
        // ruleid: nervve.java.allocation-sized-by-request
        byte[] b = new byte[Integer.parseInt(req.getParameter("n"))];
        // ok: nervve.java.allocation-sized-by-request
        byte[] c = new byte[4096];
    }

    void log(org.slf4j.Logger log, String user, String password) {
        // ruleid: nervve.java.secret-written-to-log
        log.info("login {}", password);
        // ok: nervve.java.secret-written-to-log
        log.info("login {}", user);
    }

    void find(Repo repo, javax.servlet.http.HttpServletRequest req) {
        // ruleid: nervve.java.object-reference-from-request
        repo.findById(Long.parseLong(req.getParameter("id")));
        // ok: nervve.java.object-reference-from-request
        repo.findByIdAndOwner(5L, "a");
    }

    void up(org.springframework.web.multipart.MultipartFile f, String dir) throws Exception {
        // ruleid: nervve.java.upload-saved-under-client-name
        f.transferTo(new File(dir, f.getOriginalFilename()));
        // ok: nervve.java.upload-saved-under-client-name
        f.transferTo(new File(dir, java.util.UUID.randomUUID().toString()));
    }
}
