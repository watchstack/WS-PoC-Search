package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	Bullet = "-"
)

var (
	noColor     bool
	showDesc    bool
	renderWidth = 100
)

const (
	Reset  = "\033[0m"
	Red    = "\033[31m"
	Green  = "\033[32m"
	Yellow = "\033[33m"
	Blue   = "\033[34m"
	Cyan   = "\033[36m"
	Bold   = "\033[1m"
)

func colorize(text string, colorCode string) string {
	if noColor {
		return text
	}
	return colorCode + text + Reset
}

func getAge(t time.Time) string {
	if t.IsZero() || t.Year() < 1971 {
		return "N/A"
	}

	days := int(time.Since(t).Hours() / 24)
	if days <= 0 {
		return "today"
	}
	if days < 30 {
		return fmt.Sprintf("%dd", days)
	}

	months := days / 30
	if months < 12 {
		return fmt.Sprintf("%dmo", months)
	}

	return fmt.Sprintf("%dy", days/365)
}

func main() {
	authKey := flag.String("auth", "", "Save your WatchStack API Key")
	query := flag.String("q", "", "Keyword (CVE-ID, description, etc.)")
	sortBy := flag.String("sort", "date", "Sort by: date or cvss")
	sortScore := flag.Bool("sort-score", false, "Alias for -sort cvss")
	pocOnly := flag.Bool("poc", false, "Return only vulnerabilities with verified PoCs")
	aiOnly := flag.Bool("ai", false, "Return only vulnerabilities with AI analysis")
	limit := flag.Int("limit", 10, "Results per page (max 50)")
	flag.BoolVar(&noColor, "nocolor", false, "Disable colored output")
	flag.BoolVar(&showDesc, "desc", false, "Show detailed descriptions")
	flag.Parse()

	renderWidth = detectTerminalWidth()

	if *authKey != "" {
		saveAPIKey(*authKey)
		fmt.Println("[+] API Key saved.")
		return
	}

	apiKey := loadAPIKey()
	if apiKey == "" {
		fmt.Println("[!] Use: ws-hunt -auth <key>")
		return
	}

	if *sortScore {
		*sortBy = "cvss"
	}

	options := SearchOptions{
		Query:   *query,
		Page:    1,
		Limit:   clamp(*limit, 1, 50),
		SortBy:  *sortBy,
		PoCOnly: *pocOnly,
		AIOnly:  *aiOnly,
	}.normalized()

	if *limit != options.Limit {
		fmt.Printf("%s limit adjusted to %d (allowed range: 1-50)\n", colorize("[i]", Cyan+Bold), options.Limit)
	}

	runSearchLoop(options, apiKey)
}

func runSearchLoop(options SearchOptions, apiKey string) {
	page := 1
	reader := bufio.NewReader(os.Stdin)

	for {
		current := options
		current.Page = page

		resp, err := fetchIntelligence(current, apiKey)
		if err != nil {
			fmt.Printf("\n%s %v\n", colorize("[-] Error:", Red+Bold), err)
			return
		}

		renderPageHeader(current, resp.TotalFound)

		if len(resp.Results) == 0 {
			fmt.Println(colorize("No results found for the selected filters.", Yellow+Bold))
			fmt.Println(colorize(strings.Repeat("-", renderWidth), Blue))
			return
		}

		for index, item := range resp.Results {
			itemNumber := ((page - 1) * current.Limit) + index + 1
			renderRow(itemNumber, item)
		}

		if (page*current.Limit) >= resp.TotalFound || len(resp.Results) < current.Limit {
			fmt.Println(colorize("[+] End of results.", Green+Bold))
			return
		}

		fmt.Printf("%s", colorize("[ENTER: Next page | Q: Quit]: ", Yellow+Bold))
		input, _ := reader.ReadString('\n')
		if strings.EqualFold(strings.TrimSpace(input), "q") {
			return
		}
		page++
	}
}

func renderPageHeader(options SearchOptions, totalFound int) {
	fmt.Println()
	fmt.Println(colorize(strings.Repeat("=", renderWidth), Cyan))
	fmt.Println(colorize("WatchStack Intelligence Search", Cyan+Bold))
	fmt.Printf("%s %s\n", colorize("Query:", Bold), displayQuery(options.Query))
	fmt.Printf("%s page %d | limit %d | total %d | sort %s\n",
		colorize("Request:", Bold),
		options.Page,
		options.Limit,
		totalFound,
		strings.ToUpper(options.SortBy),
	)
	fmt.Printf("%s %s\n", colorize("Filters:", Bold), formatFilterSummary(options))
	fmt.Println(colorize(strings.Repeat("=", renderWidth), Cyan))
}

func renderRow(itemNumber int, item SearchItem) {
	sevColor := severityColor(item.Severity)
	severity := strings.ToUpper(strings.TrimSpace(item.Severity))
	if severity == "" {
		severity = "UNKNOWN"
	}

	fmt.Printf("\n%s %s %s\n",
		colorize(fmt.Sprintf("#%02d", itemNumber), Cyan+Bold),
		colorize("["+item.CVEID+"]", Blue+Bold),
		colorize(severity, sevColor+Bold),
	)

	printWrapped("Title: ", item.Summary())
	fmt.Printf("CVSS: %.1f | Published: %s | Age: %s\n", item.CVSSScore, formatDate(item.PublishedAt), getAge(item.PublishedAt))
	fmt.Printf("Flags: %s\n", formatFlags(item))

	if showDesc {
		fmt.Println(colorize("Description:", Bold))
		printWrapped("  ", item.Description)

		if len(item.Exploits) > 0 {
			fmt.Println(colorize("PoCs:", Bold))
			for _, exploit := range item.Exploits {
				label := strings.TrimSpace(exploit.Source)
				if label == "" {
					label = "link"
				}
				printWrapped(fmt.Sprintf("  %s (%s): ", Bullet, label), exploit.URL)
			}
		}

		if item.AIAnalysis != nil {
			fmt.Println(colorize("AI Analysis:", Bold))
			analysis := strings.TrimSpace(item.AIAnalysis.Impact)
			vector := strings.TrimSpace(item.AIAnalysis.Vector)
			if vector != "" {
				analysis = fmt.Sprintf("%s | Vector: %s", analysis, vector)
			}
			printWrapped("  ", analysis)
		}
	}

	fmt.Println(colorize(strings.Repeat("-", renderWidth), Blue))
}

func formatFilterSummary(options SearchOptions) string {
	filters := []string{"none"}
	if options.PoCOnly || options.AIOnly {
		filters = filters[:0]
		if options.PoCOnly {
			filters = append(filters, "PoC only")
		}
		if options.AIOnly {
			filters = append(filters, "AI only")
		}
	}
	return strings.Join(filters, ", ")
}

func formatFlags(item SearchItem) string {
	flags := make([]string, 0, 3)
	if len(item.Exploits) > 0 {
		flags = append(flags, colorize(fmt.Sprintf("PoC x%d", len(item.Exploits)), Yellow+Bold))
	}
	if item.AIAnalysis != nil {
		flags = append(flags, colorize("AI", Green+Bold))
	}
	if item.CisaKev {
		flags = append(flags, colorize("KEV", Red+Bold))
	}
	if len(flags) == 0 {
		return "-"
	}
	return strings.Join(flags, " | ")
}

func severityColor(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return Red
	case "HIGH":
		return Yellow
	case "MEDIUM":
		return Cyan
	case "LOW":
		return Green
	default:
		return Cyan
	}
}

func formatDate(t time.Time) string {
	if t.IsZero() || t.Year() < 1971 {
		return "N/A"
	}
	return t.Format("2006-01-02")
}

func displayQuery(query string) string {
	query = strings.TrimSpace(query)
	if query == "" {
		return "<all intelligence entries>"
	}
	return query
}

func printWrapped(prefix string, text string) {
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		fmt.Println(prefix + "-")
		return
	}

	width := renderWidth - len(prefix)
	if width < 20 {
		width = 20
	}

	lines := wrapText(text, width)
	if len(lines) == 0 {
		fmt.Println(prefix + text)
		return
	}

	fmt.Println(prefix + lines[0])
	indent := strings.Repeat(" ", len(prefix))
	for _, line := range lines[1:] {
		fmt.Println(indent + line)
	}
}

func wrapText(text string, width int) []string {
	if width < 1 {
		return []string{text}
	}

	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}

	lines := make([]string, 0, len(words))
	current := words[0]

	for _, word := range words[1:] {
		if len(current)+1+len(word) <= width {
			current += " " + word
			continue
		}

		lines = append(lines, current)
		current = word
	}

	lines = append(lines, current)
	return lines
}

func detectTerminalWidth() int {
	width := 100

	if raw := strings.TrimSpace(os.Getenv("COLUMNS")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			width = parsed
		}
	}

	switch {
	case width < 72:
		return 72
	case width > 120:
		return 120
	default:
		return width
	}
}

func clamp(value int, min int, max int) int {
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}
