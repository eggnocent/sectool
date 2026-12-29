package a

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"io/ioutil"
	"net/http"
	"os"
	"path/filepath"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

func direct(r *http.Request) {
	name := r.FormValue("file")
	os.Open(name)                                             // want `os.Open path is built from untrusted input`
	os.ReadFile("data/" + name)                               // want `os.ReadFile path is built from untrusted input`
	os.WriteFile(filepath.Join("/tmp/app", name), nil, 0o600) // want `os.WriteFile path is built from untrusted input`
	os.Remove(r.URL.Path)                                     // want `os.Remove path is built from untrusted input`
	os.MkdirAll(r.URL.Query().Get("dir"), 0o755)              // want `os.MkdirAll path is built from untrusted input`
	os.OpenRoot(r.FormValue("root"))                          // want `os.OpenRoot path is built from untrusted input`
}

func openRoot(r *http.Request) error {
	name := r.FormValue("file")
	root, err := os.OpenRoot("/srv/uploads")
	if err != nil {
		return err
	}
	defer root.Close()
	// os.Root confines relative paths to the opened directory.
	_, _ = root.Open(name)
	_, _ = root.Create(name)
	_, _ = root.OpenFile(name, os.O_RDONLY, 0)
	_, _ = root.Stat(name)
	_, _ = root.Lstat(name)
	_ = root.Mkdir(name, 0o755)
	_ = root.Remove(name)
	_, _ = root.OpenRoot(name)
	return nil
}

func param(path string) {
	os.Open(path) // want `os.Open path is built from untrusted input`
}

func paramCaller(r *http.Request) {
	param(r.FormValue("path"))
}

// Parameters are not untrusted unless a caller in the same package passes
// tainted data.
func unusedPath(path string) {
	os.Open(path)
}

func serveFile(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, r.URL.Path) // want `ServeFile path is built from untrusted input`
}

func serveFileFS(w http.ResponseWriter, r *http.Request, fsys fs.FS) {
	http.ServeFileFS(w, r, fsys, r.URL.Path) // want `ServeFileFS path is built from untrusted input`
}

func ginHandler(c *gin.Context) {
	os.Open(c.Query("file"))                        // want `os.Open path is built from untrusted input`
	os.Open(c.Param("file"))                        // want `os.Open path is built from untrusted input`
	os.WriteFile(c.GetHeader("X-File"), nil, 0o600) // want `os.WriteFile path is built from untrusted input`
	os.Open(c.Request.URL.Path)                     // want `os.Open path is built from untrusted input`

	// filepath.Base is a path sanitizer.
	os.Open(filepath.Base(c.Param("file")))
}

func echoHandler(c echo.Context) {
	os.Open(c.QueryParam("file")) // want `os.Open path is built from untrusted input`
	os.Open(c.Param("file"))      // want `os.Open path is built from untrusted input`
	os.Open(c.Request().URL.Path) // want `os.Open path is built from untrusted input`
}

func fiberHandler(c *fiber.Ctx) {
	os.Open(c.Query("file"))  // want `os.Open path is built from untrusted input`
	os.Open(c.Params("file")) // want `os.Open path is built from untrusted input`
	os.Open(string(c.Body())) // want `os.Open path is built from untrusted input`
	os.Open(c.Get("X-File"))  // want `os.Open path is built from untrusted input`
}

func chiHandler(r *http.Request) {
	os.Open(chi.URLParam(r, "file")) // want `os.Open path is built from untrusted input`
}

type uploadForm struct {
	File string
}

func ginBindHandler(c *gin.Context) {
	var form uploadForm
	if err := c.ShouldBind(&form); err != nil {
		return
	}
	os.Open(form.File) // want `os.Open path is built from untrusted input`
}

func echoBindHandler(c echo.Context) {
	var form uploadForm
	if err := c.Bind(&form); err != nil {
		return
	}
	os.Open(form.File) // want `os.Open path is built from untrusted input`
}

func echoDefaultBinderHandler(c echo.Context) {
	var form uploadForm
	var binder echo.DefaultBinder
	if err := binder.BindQueryParams(c, &form); err != nil {
		return
	}
	os.Open(form.File) // want `os.Open path is built from untrusted input`
}

func fiberBindHandler(c *fiber.Ctx) {
	var form uploadForm
	if err := c.BodyParser(&form); err != nil {
		return
	}
	os.Open(form.File) // want `os.Open path is built from untrusted input`
}

func zipUpload(r *http.Request, dest string) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return
	}
	for _, f := range zr.File {
		os.Create(filepath.Join(dest, f.Name)) // want `os.Create path is built from untrusted input`
	}
}

func tarUpload(r *http.Request, dest string) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	tr := tar.NewReader(bytes.NewBuffer(data))
	for {
		hdr, err := tr.Next()
		if err != nil {
			return
		}
		os.Create(filepath.Join(dest, hdr.Name)) // want `os.Create path is built from untrusted input`
		info := hdr.FileInfo()
		os.Create(filepath.Join(dest, info.Name())) // want `os.Create path is built from untrusted input`
	}
}

func gzipTarUpload(r *http.Request, dest string) {
	gz, err := gzip.NewReader(bufio.NewReader(r.Body))
	if err != nil {
		return
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return
		}
		os.Create(filepath.Join(dest, hdr.Name)) // want `os.Create path is built from untrusted input`
	}
}

func upload(r *http.Request) {
	_, fh, err := r.FormFile("file")
	if err != nil {
		return
	}
	os.Open(fh.Filename) // want `os.Open path is built from untrusted input`
}

func archivePath(r *http.Request) {
	zip.OpenReader(r.FormValue("archive")) // want `zip.OpenReader path is built from untrusted input`
	ioutil.ReadFile(r.FormValue("file"))   // want `ioutil.ReadFile path is built from untrusted input`
}

func requestedFile(r *http.Request) string {
	return r.FormValue("file")
}

func useReturnedPath(r *http.Request) {
	os.Open(requestedFile(r))                                           // want `os.Open path is built from untrusted input`
	os.Open(filepath.Join("/uploads", filepath.Base(requestedFile(r)))) // safe
}

func safeName(name string) string {
	return filepath.Base(name)
}

func useSanitizedHelper(r *http.Request) {
	os.Open(filepath.Join("/uploads", safeName(r.FormValue("name")))) // safe
}

func constantPath() string {
	return "/var/www/index.html"
}

func useConstantPath() {
	os.Open(constantPath())
}

func cleanIsNotEnough(r *http.Request) {
	os.Open(filepath.Join("/uploads", filepath.Clean(r.FormValue("file")))) // want `os.Open path is built from untrusted input`
}

func safeArchive() {
	zr, err := zip.OpenReader("/var/lib/app/upload.zip")
	if err != nil {
		return
	}
	for _, f := range zr.File {
		// Constant archive path and filepath.Base stop the taint.
		os.Create(filepath.Join("/srv/data", filepath.Base(f.Name)))
	}
}

func safe(r *http.Request) {
	name := r.FormValue("file")
	// filepath.Base strips directory components and clears path taint.
	os.Open(filepath.Join("/var/www", filepath.Base(name)))

	// Static path.
	os.Open("/etc/hosts")

	// Integer index is not path data.
	id := r.FormValue("id")
	_ = id
	os.Open("/tmp/" + "static")
}

func suppressed(r *http.Request) {
	name := r.FormValue("file")
	// sectool:ignore CWE-22 -- reviewed: name is checked against an allowlist
	os.Open(name)

	os.Open(name) // sectool:ignore CWE-22 -- reviewed
}
