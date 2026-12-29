package system.log

mask contains "/input/password"

mask contains {"op": "upsert", "path": "/input/email", "value": "[masked]"} if input.input.email

mask contains "/input" if input.input.hide == true
