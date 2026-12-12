package main

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
)

func upload(c *gin.Context, f *multipart.FileHeader, dir string) {
	// ruleid: nervve.go.upload-saved-under-client-name
	c.SaveUploadedFile(f, f.Filename)
	// ruleid: nervve.go.upload-saved-under-client-name
	c.SaveUploadedFile(f, filepath.Join(dir, f.Filename))
	// ok: nervve.go.upload-saved-under-client-name
	c.SaveUploadedFile(f, filepath.Join(dir, newID()))
}

func modes(p string, d []byte) {
	// ruleid: nervve.go.world-writable-file-mode
	os.Chmod(p, 0777)
	// ruleid: nervve.go.world-writable-file-mode
	os.WriteFile(p, d, 0666)
	// ok: nervve.go.world-writable-file-mode
	os.WriteFile(p, d, 0600)
}

func clients(u string) {
	// ruleid: nervve.go.http-client-without-timeout
	http.Get(u)
	// ruleid: nervve.go.http-client-without-timeout
	c := &http.Client{}
	// ok: nervve.go.http-client-without-timeout
	d := &http.Client{Timeout: 10 * time.Second}
	_, _ = c, d
}

func logs(user, password string) {
	// ruleid: nervve.go.secret-written-to-log
	log.Printf("login %s", password)
	// ok: nervve.go.secret-written-to-log
	log.Printf("login %s", user)
}

func find(db *gorm.DB, c *gin.Context) {
	var inv Invoice
	// ruleid: nervve.go.object-reference-from-request
	db.First(&inv, c.Param("id"))
	// ok: nervve.go.object-reference-from-request
	db.Where("owner = ?", userID).First(&inv, 5)
}
