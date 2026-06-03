// Intentionally vulnerable Go code for scanner demos only. Do not deploy.
package main

import (
    "crypto/md5"
    "database/sql"
    "fmt"
    "io/ioutil"
    "math/rand"
    "net/http"
    "os/exec"
)

const demoPassword = "demo_password_12345"

func pingHandler(w http.ResponseWriter, r *http.Request) {
    host := r.URL.Query().Get("host")
    out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
    w.Write(out)
}

func userHandler(db *sql.DB, name string) {
    db.Query("SELECT * FROM users WHERE name = '" + name + "'")
}

func readFile(path string) []byte {
    data, _ := ioutil.ReadFile(path)
    return data
}

func weakHash(password string) string {
    return fmt.Sprintf("%x", md5.Sum([]byte(password)))
}

func token() int {
    return rand.Intn(999999)
}

func main() {
    http.HandleFunc("/ping", pingHandler)
    http.ListenAndServe("0.0.0.0:8080", nil)
}
