put go.mod <<'P'
module example.com/shop

go 1.25
P
put cmd/server/main.go <<'P'
package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.LoadHTMLGlob("templates/*")
	r.GET("/", func(c *gin.Context) { c.HTML(200, "home.html", gin.H{"name": "gin"}) })
	r.Run()
}
P
printf 'package main\n\nfunc main() {}\n' | put cmd/seed/main.go; echo '<h1>hello from {{ .name }}</h1>' | put templates/home.html
go mod tidy
text="hello from gin"
