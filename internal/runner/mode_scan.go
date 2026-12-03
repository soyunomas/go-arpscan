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
	Counts formatter.ScanCounts
	Results           []scanner.ScanResult
	ConflictSummaries []string
	MultiIPSummaries  []string
}

// analysisSummaries es una estructura interna para pasar los resúmenes.
type analysisSummaries struct {
	Counts formatter.ScanCounts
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
				return err
			}
			if !r.cfg.ShowProgress && !isScriptingOutput(r.cfg) {
				formatter.PrintCounts(allResults.Counts)
				return nil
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
			f.PrintFooter(allResults.ConflictSummaries, allResults.MultiIPSummaries, allResults.Counts)
		} else {
			printResults(allResults, r.cfg)
		}
	} else {
		if err := r.runScanAndPrintRealTime(); err != nil { return err }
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

	summaries.Counts.Targets = len(r.scanConfig.IPs)
	f.PrintFooter(summaries.ConflictSummaries, summaries.MultiIPSummaries, summaries.Counts)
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

	summaries.Counts.Targets = len(r.scanConfig.IPs)
	return &AnalyzedResults{
		Counts: summaries.Counts,
		Results:           allResults,
		ConflictSummaries: summaries.ConflictSummaries,
		MultiIPSummaries:  summaries.MultiIPSummaries,
	}, nil
}

// processResults consume el canal de resultados, realiza el análisis en tiempo real
// y llama a una función de callback para cada resultado procesado.
func processResults(resultsChan <-chan scanner.ScanResult, ignoreDups bool, verboseCount int, resultCallback func(scanner.ScanResult)) analysisSummaries {
	seenIPs := make(map[string]map[string]struct{})
	seenMACs := make(map[string][]string)
	var conflictSummaries []string
	conflictingIPs := 0

	for result := range resultsChan {
		macs := seenIPs[result.IP]
		if macs == nil {
			macs = make(map[string]struct{})
			seenIPs[result.IP] = macs
		}
		if _, duplicate := macs[result.MAC]; duplicate {
			if ignoreDups { continue }
			result.Status = "(DUPLICATE)"
			resultCallback(result)
			continue
		}
		if len(macs) > 0 {
			if len(macs) == 1 { conflictingIPs++ }
			result.Status = "(CONFLICT)"
			previous := make([]string, 0, len(macs))
			for mac := range macs { previous = append(previous, mac) }
			sort.Strings(previous)
			conflictSummaries = append(conflictSummaries, fmt.Sprintf("%s is in use by %s and %s", result.IP, strings.Join(previous, ", "), result.MAC))
		}
		macs[result.MAC] = struct{}{}
		seenMACs[result.MAC] = append(seenMACs[result.MAC], result.IP)
		if len(seenMACs[result.MAC]) > 1 && result.Status == "" { result.Status = "(Multi-IP)" }
		resultCallback(result)
	}
	var multiIPSummaries []string
	for mac, ips := range seenMACs {
		if len(ips) > 1 {
			sort.Strings(ips)
			multiIPSummaries = append(multiIPSummaries, fmt.Sprintf("MAC %s responds for multiple IPs: %s", mac, strings.Join(ips, ", ")))
		}
	}
	sort.Strings(multiIPSummaries)
	sort.Strings(conflictSummaries)
	return analysisSummaries{
		Counts: formatter.ScanCounts{RespondingIPs:len(seenIPs),DevicesFound:len(seenMACs),ConflictingIPs:conflictingIPs},
		ConflictSummaries:conflictSummaries,
		MultiIPSummaries:multiIPSummaries,
	}
}
