//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("Installer SatSet Yok hanya untuk Windows. Build dengan GOOS=windows.")
}
