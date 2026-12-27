put go.mod <<'P'
module example.com/notes

go 1.25
P
put main.go <<'P'
package main

import (
	"database/sql"
	"net/http"

	"github.com/labstack/echo/v4"
	_ "github.com/mattn/go-sqlite3"
)

func main() {
	db, _ := sql.Open("sqlite3", "/tmp/a.db")
	e := echo.New()
	e.GET("/", func(c echo.Context) error {
		var n int
		if err := db.QueryRow("select 40 + 2").Scan(&n); err != nil {
			return err
		}
		return c.JSON(http.StatusOK, map[string]int{"echo": n})
	})
	e.Logger.Fatal(e.Start(":1323"))
}
P
go mod tidy
text='"echo":42' needs="disk"
