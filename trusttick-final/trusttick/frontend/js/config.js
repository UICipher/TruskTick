const CONFIG = {
  
  // On your own machine we talk to the local backend. When the site is deployed,
  
  // replace the REPLACE-WITH-YOUR-BACKEND-URL text below with the live backend address (no trailing slash).
  
  API_BASE_URL: ["localhost", "127.0.0.1", ""].indexOf(location.hostname) !== -1
    
    ? "http://localhost:8000"
    
    : "https://8080-ity3ne1j2vbnwm3kxkpuo-8af31065.us5.manus.computer",
  

  
  ENDPOINTS: {
    
    VERIFY: "/verify",
    
    LEDGER_UPLOAD: "/ledger/upload",
    
    HISTORY: "/history",
    
    REPORT: "/report"
      
  },
  

  
  FIELDS: {
    
    VERIFY_FILE: "image",
    
    LEDGER_FILE: "file",
    
    LEDGER_MODE: "mode",
    
    SHOP_ID: "shop_id"
      
  },
  

  
  LEDGER_COLUMNS: ["txn_id", "amount", "time", "sender", "app"],
  

  
  DEFAULT_LEDGER_MODE: "append",
  

  
  EXPECTED_STEPS: [
    
    "guardian_input",
    
    "reader",
    
    "guardian_output",
    
    "matcher",
    
    "verdict"
    
  ],
  

  
  STEP_LABELS: {
    
    guardian_input: "Guardian · input check",
    
    reader: "Reader",
    
    guardian_output: "Guardian · output check",
    
    matcher: "Matcher",
    
    verdict: "Verdict"
      
  },
  

  
  ALLOWED_IMAGE_TYPES: ["image/jpeg", "image/png"],
  
  ALLOWED_IMAGE_EXT: ["jpg", "jpeg", "png"],
  

  
  MAX_IMAGE_MB: 10,
  
  MAX_CSV_MB: 5,
  

  
  REQUEST_TIMEOUT_MS: 90000,
  

  
  USE_MOCK: false
    
};

















































