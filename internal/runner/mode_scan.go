// internal/runner/mode_scan.go
package runner

import (
	"fmt"
	"go-arpscan/internal/formatter"
	"go-arpscan/internal/scanner"
	"log"
	"net"
	"os"
	"sort"
	"strings"

	"github.com/schollz/progressbar/v3"
)

// startScannerEngine elige entre el motor "fast" (AF_PACKET zero-alloc, Linux)
// y el motor original (gopacket/pcap). Si Fast está activado pero la
// configuración no es soportable (vlan, llc, overrides…), cae al motor
// original con un aviso. *[Regla 75: Fast-Path vs Slow-Path]*.
func startScannerEngine(scanCfg *scanner.Config, verbosity int) (*scanner.ScanStream, error) {
	if scanCfg.Fast {
		if scanner.FastEligible(scanCfg) {
			if verbosity >= 1 {
				log.Println("Active engine: FAST (AF_PACKET zero-alloc).")
			}
			return scanner.StartFastScan(scanCfg)
		}
		if verbosity >= 0 {
			log.Println("Warning: --fast is not compatible with the current configuration; using standard engine.")
		}
	}
	return scanner.StartScan(scanCfg)
}

// AnalyzedResults contiene los resultados del escaneo junto con los resúmenes de análisis.
type AnalyzedResults struct {
	Results           []scanner.ScanResult
	ConflictSummaries []string
	MultiIPSummaries  []string
}

// analysisSummaries es una estructura interna para pasar los resúmenes.
type analysisSummaries struct {
	ConflictSummaries []string
	MultiIPSummaries  []string
}

// runScanMode es el punto de entrada para la lógica de escaneo estándar.
func (r *Runner) runScanMode() error {
	// Imprimir cabecera informativa si no estamos en modo scripting o diff
	if !isScriptingOutput(r.cfg) && r.cfg.StateFilePath == "" && !r.cfg.ShowProgress {
		printScanHeader(r.scanConfig, r.cfg)
	}

	shouldBufferResults := isScriptingOutput(r.cfg) || r.cfg.ShowProgress || r.cfg.StateFilePath != ""

	if shouldBufferResults {
		if !isScriptingOutput(r.cfg) && r.cfg.StateFilePath == "" {
			log.Printf("Starting scan on interface %s (%s)", r.scanConfig.Interface.Name, r.scanConfig.Interface.HardwareAddr)
			log.Printf("Targets to scan: %d IPs", len(r.scanConfig.IPs))
		}

		allResults, err := r.runScanAndCollect()
		if err != nil { return err }

		if r.cfg.StateFilePath != "" {
			if err := r.saveStateToFile(allResults, r.cfg.StateFilePath); err != nil {
				// Es una advertencia, no un error fatal, para no interrumpir otros flujos.
				log.Printf("Warning: could not save state file: %v", err)
			}
			if !r.cfg.ShowProgress && !isScriptingOutput(r.cfg) {
				return nil // Si solo queríamos guardar, hemos terminado.
			}
		}

		sort.Slice(allResults.Results, func(i, j int) bool {
			ipA := net.ParseIP(allResults.Results[i].IP)
			ipB := net.ParseIP(allResults.Results[j].IP)
			if ipA == nil || ipB == nil {
				return allResults.Results[i].IP < allResults.Results[j].IP
			}
			return string(ipA.To16()) < string(ipB.To16())
		})

		if !isScriptingOutput(r.cfg) {
			f := formatter.NewDefaultFormatter(r.cfg.ShowRTT)
			f.PrintHeader()
			for _, res := range allResults.Results {
				f.PrintResult(res)
			}
			f.PrintFooter(allResults.ConflictSummaries, allResults.MultiIPSummaries)
		} else {
			printResults(allResults, r.cfg)
		}
	} else {
		if err := r.runScanAndPrintRealTime(); err != nil { return err }
	}

	if !isScriptingOutput(r.cfg) && r.cfg.StateFilePath == "" && !r.cfg.DiffMode {
		log.Println("Scan completed.")
	}
	return nil
}

func (r *Runner) runScanAndPrintRealTime() error {
	var f formatter.Formatter
	if r.cfg.Plain {
		f = formatter.NewPlainFormatter(r.cfg.ShowRTT)
	} else {
		f = formatter.NewDefaultFormatter(r.cfg.ShowRTT)
	}

	stream, err := startScannerEngine(r.scanConfig, r.cfg.VerboseCount)
	if err != nil { return err }

	f.PrintHeader()

	summaries := processResults(stream.Results, r.cfg.IgnoreDups, r.cfg.VerboseCount, f.PrintResult)
	if err := <-stream.Done; err != nil { return err }

	f.PrintFooter(summaries.ConflictSummaries, summaries.MultiIPSummaries)
	return nil
}

func (r *Runner) runScanAndCollect() (*AnalyzedResults, error) {
	if r.cfg.ShowProgress && !isScriptingOutput(r.cfg) {
		bar := progressbar.NewOptions(
			len(r.scanConfig.IPs)*r.scanConfig.Retry,
			progressbar.OptionSetWriter(os.Stderr),
			progressbar.OptionShowCount(),
			progressbar.OptionSetWidth(30),
			progressbar.OptionSpinnerType(14),
			progressbar.OptionFullWidth(),
		)
		r.scanConfig.ProgressBar = bar
	}

	stream, err := startScannerEngine(r.scanConfig, r.cfg.VerboseCount)
	if err != nil { return nil, err }

	var allResults []scanner.ScanResult
	summaries := processResults(stream.Results, r.cfg.IgnoreDups, r.cfg.VerboseCount, func(result scanner.ScanResult) {
		allResults = append(allResults, result)
	})

	if err := <-stream.Done; err != nil { return nil, err }
	if r.scanConfig.ProgressBar != nil {
		_ = r.scanConfig.ProgressBar.Finish()
	}

	return &AnalyzedResults{
		Results:           allResults,
		ConflictSummaries: summaries.ConflictSummaries,
		MultiIPSummaries:  summaries.MultiIPSummaries,
	}, nil
}

// processResults consume el canal de resultados, realiza el análisis en tiempo real
// y llama a una función de callback para cada resultado procesado.
func processResults(resultsChan <-chan scanner.ScanResult, ignoreDups bool, verboseCount int, resultCallback func(scanner.ScanResult)) analysisSummaries {
	seenIPs := make(map[string]string)
	seenMACs := make(map[string][]string)
	var conflictSummaries []string

	for result := range resultsChan {
		// 1. Detección de Conflictos y Duplicados (Jerarquía estricta)
		if previousMAC, found := seenIPs[result.IP]; found {
			// Caso A: La IP ya ha sido vista.
			if previousMAC != result.MAC {
				// Conflicto de IP: Misma IP, diferente MAC.
				result.Status = "(CONFLICT)"
				summary := fmt.Sprintf("%s is in use by %s and %s", result.IP, previousMAC, result.MAC)
				conflictSummaries = append(conflictSummaries, summary)
			} else {
				// Duplicado Exacto: Misma IP, misma MAC.
				if ignoreDups {
					if verboseCount >= 1 {
						log.Printf("Duplicate response for %s (%s) ignored.", result.IP, result.MAC)
					}
					continue // Saltamos el callback y el resto de lógica
				}
				result.Status = "(DUPLICATE)"

				// IMPORTANTE: Si es un duplicado exacto, NO seguimos comprobando Multi-IP.
				// Simplemente imprimimos que es un duplicado y pasamos al siguiente.
				resultCallback(result)
				continue
			}
		} else {
			// Caso B: Primera vez que vemos esta IP.
			seenIPs[result.IP] = result.MAC
		}

		// 2. Detección de Multi-IP (Una MAC tiene varias IPs)
		// Solo llegamos aquí si NO es un duplicado exacto (o es la primera vez, o es un conflicto).

		ipsForMAC := seenMACs[result.MAC]
		isNewIPForThisMAC := true

		// Verificamos si esta IP ya estaba registrada para esta MAC
		for _, seenIP := range ipsForMAC {
			if seenIP == result.IP {
				isNewIPForThisMAC = false
				break
			}
		}

		if isNewIPForThisMAC {
			seenMACs[result.MAC] = append(ipsForMAC, result.IP)

			// Si esta MAC ya tiene más de una IP asociada, y el status actual está limpio,
			// marcamos como Multi-IP.
			if len(seenMACs[result.MAC]) > 1 && result.Status == "" {
				result.Status = "(Multi-IP)"
			}
		}

		resultCallback(result)
	}

	var multiIPSummaries []string
	for mac, seenIPsForMac := range seenMACs {
		if len(seenIPsForMac) > 1 {
			summary := fmt.Sprintf("MAC %s responds for multiple IPs: %s", mac, strings.Join(seenIPsForMac, ", "))
			multiIPSummaries = append(multiIPSummaries, summary)
		}
	}

	return analysisSummaries{
		ConflictSummaries: conflictSummaries,
		MultiIPSummaries:  multiIPSummaries,
	}
}
