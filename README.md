# Spur.us Captcha Solver

A Go-based tool that bypasses Spur.us's Monocle captcha system to extract IP intelligence data.

## Usage

```bash
go run x.go [flags]
```

## Command Line Arguments

- `-proxy` - Optional proxy URL (e.g., `http://proxy:port` or `socks5://proxy:port`)
- `-ip` - Target IP address to query (defaults to `217.174.245.249`)

## Examples

Query default IP without proxy:
```bash
go run x.go
```

Query specific IP with proxy:
```bash
go run x.go -ip 1.2.3.4 -proxy http://proxy.example.com:8080
```

Query with SOCKS5 proxy:
```bash
go run x.go -ip 8.8.8.8 -proxy socks5://127.0.0.1:1080
```

## Output

The tool outputs structured JSON data containing:
- Infrastructure type
- Device count
- Observed risks
- Organization details
- Anonymization status
- Detected proxy providers

Example output:
```json
{
  "infra_type": "Unknown",
  "device_count": "2",
  "observed_risks": "Callback Proxy", 
  "org": "Example ISP",
  "anon_status": "Not Anonymous",
  "providers": [
    "PROVIDER1_PROXY",
    "PROVIDER2_PROXY"
  ]
}
```

## How It Works

1. Bypasses Monocle captcha using browser fingerprinting simulation
2. Obtains session cookie for authenticated access
3. Scrapes IP intelligence data from HTML pages
4. Outputs structured JSON data 
