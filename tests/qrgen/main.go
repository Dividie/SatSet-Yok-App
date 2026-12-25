// Membuat PNG QR code persis seperti aplikasi desktop (go-qrcode, level Medium)
// untuk diuji dibaca ZXing (mesin scan aplikasi Android).
package main

import (
	"fmt"
	"os"

	qrcode "github.com/skip2/go-qrcode"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Println("pakai: qrgen <payload> <file.png>")
		os.Exit(2)
	}
	if err := qrcode.WriteFile(os.Args[1], qrcode.Medium, 512, os.Args[2]); err != nil {
		panic(err)
	}
	fmt.Println("QR_PNG_OK", os.Args[2])
}
