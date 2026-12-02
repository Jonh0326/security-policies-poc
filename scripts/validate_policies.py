from pathlib import Path
from datetime import datetime, timezone
import re
import sys
import yaml

def validate(path):
    data = yaml.safe_load(path.read_text())
    if not isinstance(data, dict) or not isinstance(data.get('version'), str) or not re.fullmatch(r'v\d+\.\d+\.\d+',data['version']):
        raise ValueError('invalid version')
    if set(data) - {'version','ignore','patch'} or data.get('patch',{}) != {}:
        raise ValueError('only ignore policies permitted in this lab')
    if not isinstance(data.get('ignore'),dict): raise ValueError('ignore must be a mapping')
    for issue, rules in data['ignore'].items():
        if not isinstance(issue,str) or not issue.startswith('SNYK-') or not isinstance(rules,list) or not rules:
            raise ValueError('invalid issue or rules')
        for rule in rules:
            if not isinstance(rule,dict) or len(rule)!=1: raise ValueError('invalid path mapping')
            for dep, details in rule.items():
                if not isinstance(dep,str) or not isinstance(details,dict): raise ValueError('invalid rule')
                if not isinstance(details.get('reason'),str) or not details['reason'].strip(): raise ValueError('missing reason')
                expiry=details.get('expires')
                if not isinstance(expiry,str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z',expiry):
                    raise ValueError('expiry must be quoted UTC ISO 8601 with milliseconds')
                expires=datetime.fromisoformat(expiry.replace('Z','+00:00'))
                if expires<=datetime.now(timezone.utc): print(f'WARNING: expired policy {path}: {issue} (allowed for expiry test)')
    return len(data['ignore'])

if __name__=='__main__':
    root=Path('policies'); errors=[]
    repos=[p for p in root.iterdir() if p.is_dir()] if root.is_dir() else []
    if not repos: errors.append('No policy directories')
    for repo in repos:
        for prod in ('sca','container'):
            p=repo/prod/'.snyk'
            try: print(f'{p}: {validate(p)} ignored IDs')
            except (OSError,ValueError,TypeError,yaml.YAMLError) as e: errors.append(f'{p}: {e}')
    for e in errors: print(e,file=sys.stderr)
    sys.exit(bool(errors))
