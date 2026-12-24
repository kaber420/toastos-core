// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/IceWhaleTech/CasaOS/common"
	"github.com/IceWhaleTech/CasaOS/internal/updater"
)

func usage() {
	fmt.Fprintf(os.Stderr, `Uso: toast-updater <comando> [opciones]

Comandos:
  check      Consultar versión disponible y validar firma Ed25519
  apply      Descargar, verificar, respaldar, instalar y validar actualización
  rollback   Revertir al último respaldo válido en /var/backups/toastnms/
  keygen     Generar par de llaves Ed25519 (toast-release.key / toast-release.pub)
  sign       Firmar un archivo con la llave privada Ed25519 (<archivo>.sig)
  version    Mostrar versión embebida
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version":
		fmt.Println(common.VERSION)
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		baseURL := fs.String("base-url", "", "URL base del servidor de releases")
		insecureLAN := fs.Bool("insecure-lan", false, "Permitir HTTP/sin firma para pruebas en LAN")
		pubKey := fs.String("pubkey", "", "Ruta a llave pública Ed25519 adicional")
		_ = fs.Parse(os.Args[2:])

		res, err := updater.Check(updater.CheckOptions{
			BaseURL:     *baseURL,
			InsecureLAN: *insecureLAN,
			PubKeyPath:  *pubKey,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("local=%s\nremote=%s\nmin_version=%s\nneed_update=%v\nsigned=%v\n",
			res.LocalVersion, res.RemoteVersion, res.MinVersion, res.NeedUpdate, res.Signed)
	case "apply":
		fs := flag.NewFlagSet("apply", flag.ExitOnError)
		baseURL := fs.String("base-url", "", "URL base del servidor de releases")
		targetVer := fs.String("version", "", "Versión objetivo (por defecto la de version.json)")
		allowDowngrade := fs.Bool("allow-downgrade", false, "Permitir downgrade controlado si target >= min_version")
		insecureLAN := fs.Bool("insecure-lan", false, "Permitir HTTP/sin firma para pruebas en LAN")
		pubKey := fs.String("pubkey", "", "Ruta a llave pública Ed25519 adicional")
		keepBackups := fs.Int("keep-backups", updater.DefaultKeepBackups, "Número de respaldos a conservar (0 o negativo = no borrar)")
		logFile := fs.String("log", "", "Archivo donde duplicar el log de progreso")
		_ = fs.Parse(os.Args[2:])

		err := updater.Apply(updater.ApplyOptions{
			BaseURL:        *baseURL,
			TargetVersion:  *targetVer,
			AllowDowngrade: *allowDowngrade,
			InsecureLAN:    *insecureLAN,
			PubKeyPath:     *pubKey,
			KeepBackups:    *keepBackups,
			LogFile:        *logFile,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "rollback":
		fs := flag.NewFlagSet("rollback", flag.ExitOnError)
		fromDir := fs.String("from", "", "Directorio de respaldo específico")
		logFile := fs.String("log", "", "Archivo donde duplicar el log de progreso")
		_ = fs.Parse(os.Args[2:])

		err := updater.Rollback(updater.RollbackOptions{
			FromDir: *fromDir,
			LogFile: *logFile,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ExitOnError)
		outDir := fs.String("out", ".", "Directorio de salida para las llaves Ed25519")
		_ = fs.Parse(os.Args[2:])

		priv, pub, err := updater.GenerateKeypair(*outDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("private_key=%s\npublic_key=%s\n", priv, pub)
	case "sign":
		fs := flag.NewFlagSet("sign", flag.ExitOnError)
		keyPath := fs.String("key", "", "Ruta a la llave privada Ed25519")
		filePath := fs.String("file", "", "Archivo a firmar")
		_ = fs.Parse(os.Args[2:])

		if *keyPath == "" || *filePath == "" {
			fmt.Fprintln(os.Stderr, "Error: --key y --file son obligatorios")
			os.Exit(1)
		}
		sig, err := updater.SignFile(*keyPath, *filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(sig)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "Comando desconocido: %s\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}
