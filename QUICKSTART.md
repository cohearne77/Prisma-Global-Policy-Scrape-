# Quick Start Guide

## Setup (5 minutes)

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure Credentials
Copy the example .env file and add your credentials:
```bash
cp .env.example .env
```

Edit `.env` and replace:
- `your_client_id_here@....` with your actual Client ID
- `your_client_secret_here` with your actual Client Secret
- `1234567890` with your actual TSG ID
- Set your region: `americas`, `europe`, or `asia`

### 3. Run the Script

Extract all policies:
```bash
python extract_policies.py --all
```

Or extract specific policy types:
```bash
# Path policies only
python extract_policies.py --path

# QoS policies only
python extract_policies.py --qos

# Multiple types
python extract_policies.py --path --qos --nat
```

### 4. View Results

Output files are saved in the `output/` directory with timestamps:
```bash
ls -lh output/
```

View a policy file:
```bash
cat output/path_policies_*.yaml
```

## Common Commands

```bash
# Extract all policies to custom directory
python extract_policies.py --all --output-dir ./backups

# Extract only security policies
python extract_policies.py --ngfw

# View help
python extract_policies.py --help

# Check logs
tail -f prisma_policy_extract.log
```

## Troubleshooting

If you get authentication errors:
1. Double-check credentials in `.env` file
2. Verify your service account has proper permissions
3. Ensure correct region is set
4. Check the log file: `cat prisma_policy_extract.log`

## Next Steps

- Schedule regular extractions with cron/Task Scheduler
- Version control your policy exports
- Compare policies across different time periods
- Use the YAML output for documentation or automation
