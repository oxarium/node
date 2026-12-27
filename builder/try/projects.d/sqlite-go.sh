printf 'module example.com/shop\n\ngo 1.25\n' | put go.mod
put main.go <<'P'
package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

func main() {
	path := os.Getenv("DB_PATH")
	if path == "" {
		path = "data/shop.db"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		log.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := db.Exec("create table if not exists t (a)"); err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/add" {
			db.Exec("insert into t values (1)")
		}
		var n int
		db.QueryRow("select count(*) from t").Scan(&n)
		fmt.Fprint(w, "rows ", n)
	})
	log.Fatal(http.ListenAndServe(":"+os.Getenv("PORT"), nil))
}
P
go mod tidy
needs="disk" text="rows 0" adds=/add kept="rows 1"
