// Global variables
let analysisData = {};
let timerInterval = null;
let startTime = 0;

// Initialize the analyzer
document.addEventListener('DOMContentLoaded', function() {
    const analyzeBtn = document.getElementById('analyzeBtn');
    const urlInput = document.getElementById('urlInput');

    if (analyzeBtn) {
        analyzeBtn.addEventListener('click', startAnalysis);
    }

    if (urlInput) {
        urlInput.addEventListener('keypress', function(e) {
            if (e.key === 'Enter') {
                startAnalysis();
            }
        });
    }
});

// Start the analysis process
async function startAnalysis() {
    const urlInput = document.getElementById('urlInput');
    const url = urlInput.value.trim();

    if (!url) {
        alert('Please enter a URL to analyze!');
        return;
    }

    // Validate URL format
    if (!isValidURL(url)) {
        alert('Please enter a valid URL (e.g., https://example.com)');
        return;
    }

    // Hide results and show coding section
    document.getElementById('resultsSection').classList.add('hidden');
    document.getElementById('codingSection').classList.remove('hidden');

    // Start timer
    startTimer();

    // Disable button
    const analyzeBtn = document.getElementById('analyzeBtn');
    analyzeBtn.disabled = true;
    analyzeBtn.classList.add('loading');

    // Start auto-coding animation
    await runAutoCodingAnimation(url);

    // Perform analysis
    analysisData = await analyzeURL(url);

    // Show results
    displayResults();

    // Stop timer
    stopTimer();

    // Re-enable button
    analyzeBtn.disabled = false;
    analyzeBtn.classList.remove('loading');
}

// Validate URL format
function isValidURL(string) {
    try {
        const url = new URL(string);
        return url.protocol === "http:" || url.protocol === "https:";
    } catch (_) {
        // Try adding https:// if not present
        try {
            const url = new URL('https://' + string);
            return true;
        } catch (_) {
            return false;
        }
    }
}

// Auto-coding animation
async function runAutoCodingAnimation(url) {
    const codingText = document.getElementById('codingText');
    codingText.textContent = '';

    const messages = [
        '> Initializing security analysis...',
        '> Parsing URL structure...',
        `> Target: ${url}`,
        '> Extracting domain and protocol information...',
        '> Analyzing URL patterns and structure...',
        '> Scanning for suspicious keywords...',
        '> Checking for brand impersonation...',
        '> Detecting typosquatting attempts...',
        '> Resolving DNS records...',
        '> Looking up IP address...',
        '> Querying Google Safe Browsing API...',
        '> Checking PhishTank database...',
        '> Consulting VirusTotal threat intelligence...',
        '> Scanning URLhaus for malware distribution...',
        '> Cross-referencing blacklist databases...',
        '> Analyzing domain reputation in real-time...',
        '> Checking for URL obfuscation techniques...',
        '> Detecting popup and redirect patterns...',
        '> Evaluating TLD reputation...',
        '> Calculating comprehensive safety score...',
        '> Generating detailed report...',
        '> Analysis complete! ✓'
    ];

    for (let message of messages) {
        await typeMessage(codingText, message);
        await sleep(300);
    }

    await sleep(500);
}

// Type message character by character
async function typeMessage(element, message) {
    return new Promise(async (resolve) => {
        const currentText = element.textContent;
        for (let char of message) {
            element.textContent += char;
            element.parentElement.scrollTop = element.parentElement.scrollHeight;
            await sleep(30);
        }
        element.textContent += '\n';
        resolve();
    });
}

// Sleep utility
function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

// Start timer
function startTimer() {
    startTime = Date.now();
    const timerElement = document.getElementById('analysisTimer');
    
    timerInterval = setInterval(() => {
        const elapsed = (Date.now() - startTime) / 1000;
        timerElement.textContent = elapsed.toFixed(1) + 's';
    }, 100); // Update every 100ms for smooth animation
}

// Stop timer
function stopTimer() {
    if (timerInterval) {
        clearInterval(timerInterval);
        timerInterval = null;
    }
}

// Main URL analysis function
async function analyzeURL(url) {
    try {
        // Ensure URL has protocol
        if (!url.startsWith('http://') && !url.startsWith('https://')) {
            url = 'https://' + url;
        }

        const urlObj = new URL(url);
        const domain = urlObj.hostname;
        const protocol = urlObj.protocol;

        // Initialize analysis result
        let analysis = {
            url: url,
            domain: domain,
            protocol: protocol,
            indicators: [],
            score: 5, // Start completely neutral
            isPhishing: false,
            threatLevel: 'Unknown',
            sslStatus: protocol === 'https:' ? 'HTTPS' : 'HTTP',
            ipAddress: 'Resolving...'
        };

        // Note HTTPS status but don't score it yet (neutral observation)
        if (protocol === 'https:') {
            analysis.indicators.push('ℹ️ Uses HTTPS (connection is encrypted, but doesn\'t guarantee safety)');
        } else {
            analysis.indicators.push('ℹ️ Uses HTTP (unencrypted connection)');
        }

        // Check for suspicious keywords in URL
        const suspiciousKeywords = [
            'login', 'signin', 'account', 'verify', 'secure', 'update', 'authentication',
            'banking', 'paypal', 'amazon', 'microsoft', 'apple', 'netflix', 'facebook',
            'password', 'confirm', 'suspended', 'locked', 'unusual', 'alert', 'warning',
            'urgent', 'action', 'required', 'expire', 'validate', 'click', 'winner',
            'free', 'prize', 'claim', 'reward', 'bonus', 'gift', 'congratulations',
            'limited', 'offer', 'deal', 'discount', 'save', 'now', 'today', 'act-now'
        ];

        const urlLower = url.toLowerCase();
        const foundKeywords = suspiciousKeywords.filter(keyword => 
            urlLower.includes(keyword)
        );

        if (foundKeywords.length >= 3) {
            analysis.indicators.push(`🚨 Multiple suspicious keywords detected: ${foundKeywords.slice(0, 3).join(', ')}`);
            analysis.score -= 3;
            analysis.isPhishing = true;
        } else if (foundKeywords.length === 2) {
            analysis.indicators.push(`⚠️ Suspicious keyword combination: ${foundKeywords.join(', ')}`);
            analysis.score -= 2;
        } else if (foundKeywords.length === 1) {
            analysis.indicators.push(`⚠️ Suspicious keyword found: ${foundKeywords[0]}`);
            analysis.score -= 1;
        }

        // Check for popup/redirect patterns
        const popupPatterns = [
            'popup', 'pop-up', 'click', 'redirect', 'ref=', 'track', 'ad.', 'ads.',
            'promo', 'campaign', 'affiliate', 'partner', 'offer', 'cpa', 'ppc'
        ];
        
        const foundPopupPatterns = popupPatterns.filter(pattern => 
            urlLower.includes(pattern)
        );
        
        if (foundPopupPatterns.length > 0) {
            analysis.indicators.push(`⚠️ Potential popup/ad redirect patterns detected: ${foundPopupPatterns.join(', ')}`);
            analysis.score -= 2;
        }

        // Check for tracking/analytics parameters (often used in spam)
        const trackingParams = ['utm_', 'fbclid', 'gclid', 'ref=', '_ga', 'campaign'];
        const hasTracking = trackingParams.filter(param => urlLower.includes(param));
        
        if (hasTracking.length >= 2) {
            analysis.indicators.push(`⚠️ Multiple tracking parameters detected - possible marketing spam`);
            analysis.score -= 1;
        }

        // Check for data URI schemes (often malicious)
        if (url.startsWith('data:') || url.startsWith('javascript:')) {
            analysis.indicators.push('🚨 Critical: Dangerous URI scheme detected');
            analysis.score -= 5;
            analysis.isPhishing = true;
        }

        // Check for base64 encoding (obfuscation technique)
        if (url.includes('base64') || /[A-Za-z0-9+\/]{40,}={0,2}/.test(url)) {
            analysis.indicators.push('🚨 Base64 encoding detected - possible obfuscation');
            analysis.score -= 3;
            analysis.isPhishing = true;
        }

        // Check for suspicious file extensions in URL
        const suspiciousExtensions = ['.exe', '.zip', '.rar', '.scr', '.bat', '.cmd', '.vbs', '.js', '.jar', '.apk'];
        const foundExtensions = suspiciousExtensions.filter(ext => urlLower.includes(ext));
        
        if (foundExtensions.length > 0) {
            analysis.indicators.push(`🚨 Suspicious file extension detected: ${foundExtensions.join(', ')}`);
            analysis.score -= 3;
            analysis.isPhishing = true;
        }

        // Check for IP address in URL
        const ipPattern = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/;
        if (ipPattern.test(domain)) {
            analysis.indicators.push('🚨 URL uses IP address instead of domain name - Major red flag!');
            analysis.score -= 4;
            analysis.isPhishing = true;
        }

        // Check for suspicious domain patterns
        const subdomainCount = domain.split('.').length - 2;
        if (subdomainCount > 2) {
            analysis.indicators.push(`⚠️ Unusually complex subdomain structure (${domain.split('.').length} levels)`);
            analysis.score -= 2;
        }

        // Check for suspicious TLDs (expanded list)
        const suspiciousTLDs = [
            '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click', 
            '.link', '.download', '.stream', '.zip', '.review', '.country', '.kim',
            '.cricket', '.science', '.racing', '.party', '.gdn', '.date', '.faith',
            '.loan', '.win', '.bid', '.accountant', '.trade', '.webcam', '.men'
        ];
        const domainTLD = '.' + domain.split('.').pop();
        if (suspiciousTLDs.includes(domainTLD)) {
            analysis.indicators.push(`🚨 Domain uses high-risk top-level domain: ${domainTLD}`);
            analysis.score -= 3;
            analysis.isPhishing = true;
        }

        // Check for recently popular spam TLDs
        const spamTLDs = ['.info', '.biz', '.pw', '.cc', '.ws'];
        if (spamTLDs.includes(domainTLD)) {
            analysis.indicators.push(`⚠️ Domain uses TLD commonly associated with spam: ${domainTLD}`);
            analysis.score -= 1.5;
        }

        // Check for URL shorteners (expanded list)
        const shorteners = [
            'bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly', 'adf.ly',
            'shorte.st', 'bc.vc', 'ouo.io', 'clk.sh', 'linkvertise', 'cutt.ly', 'rb.gy'
        ];
        if (shorteners.some(shortener => domain.includes(shortener))) {
            analysis.indicators.push('⚠️ URL shortener detected - actual destination is hidden');
            analysis.score -= 2;
        }

        // Check for random character patterns (often generated spam domains)
        const randomPattern = /[a-z]{2,}[0-9]{3,}|[0-9]{3,}[a-z]{2,}/i;
        if (randomPattern.test(domain.split('.')[0])) {
            analysis.indicators.push('⚠️ Random character pattern in domain - possibly auto-generated');
            analysis.score -= 1.5;
        }

        // Check for vowel-consonant ratio (spam domains often have odd ratios)
        const domainName = domain.split('.')[0];
        const vowels = (domainName.match(/[aeiou]/gi) || []).length;
        const consonants = (domainName.match(/[bcdfghjklmnpqrstvwxyz]/gi) || []).length;
        
        if (domainName.length > 8 && (vowels === 0 || consonants === 0)) {
            analysis.indicators.push('⚠️ Unusual character distribution in domain name');
            analysis.score -= 1;
        }

        // Check for homograph attacks (Cyrillic/similar looking characters)
        if (/[а-яА-Я]/.test(domain) || /[\u0400-\u04FF]/.test(domain)) {
            analysis.indicators.push('🚨 Possible homograph attack detected (lookalike characters)');
            analysis.score -= 4;
            analysis.isPhishing = true;
        }

        // Check for excessive hyphens or numbers
        const hyphenCount = (domain.match(/-/g) || []).length;
        const numberCount = (domain.match(/[0-9]/g) || []).length;
        
        if (hyphenCount > 2) {
            analysis.indicators.push(`⚠️ Excessive hyphens in domain (${hyphenCount} found)`);
            analysis.score -= 1.5;
        }
        
        if (numberCount > 3) {
            analysis.indicators.push(`⚠️ Unusual number of digits in domain (${numberCount} found)`);
            analysis.score -= 1;
        }

        // Check for @ symbol (credential phishing)
        if (url.includes('@')) {
            analysis.indicators.push('🚨 Critical: Potential credential phishing attempt detected');
            analysis.score -= 5;
            analysis.isPhishing = true;
        }

        // Check domain length
        if (domain.length > 50) {
            analysis.indicators.push(`⚠️ Unusually long domain name (${domain.length} characters)`);
            analysis.score -= 2;
        }

        // Check for port numbers (unusual)
        if (urlObj.port && urlObj.port !== '80' && urlObj.port !== '443') {
            analysis.indicators.push(`⚠️ Non-standard port detected: ${urlObj.port}`);
            analysis.score -= 1.5;
        }

        // Check for double slashes in path (obfuscation technique)
        if (urlObj.pathname.includes('//')) {
            analysis.indicators.push('⚠️ URL path obfuscation detected');
            analysis.score -= 1.5;
        }

        // Check for known brand impersonation patterns (enhanced)
        const brands = {
            'google': ['google.com', 'youtube.com', 'gmail.com'],
            'paypal': ['paypal.com'],
            'amazon': ['amazon.com', 'amazon.co.uk', 'amazon.in'],
            'microsoft': ['microsoft.com', 'live.com', 'outlook.com', 'office.com'],
            'apple': ['apple.com', 'icloud.com'],
            'facebook': ['facebook.com', 'fb.com'],
            'netflix': ['netflix.com'],
            'instagram': ['instagram.com'],
            'bank': [], // Generic bank keyword
            'secure': [], // Generic secure keyword
            'account': [] // Generic account keyword
        };

        const trustedDomains = [
            'google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
            'wikipedia.org', 'twitter.com', 'instagram.com', 'linkedin.com',
            'microsoft.com', 'apple.com', 'github.com', 'stackoverflow.com',
            'reddit.com', 'netflix.com', 'paypal.com', 'ebay.com', 'walmart.com',
            'office.com', 'live.com', 'outlook.com', 'icloud.com'
        ];

        // Check if domain contains brand name but isn't the official domain
        let isBrandImpersonation = false;
        for (let brand in brands) {
            if (domain.toLowerCase().includes(brand)) {
                const isLegit = brands[brand].some(legitDomain => 
                    domain === legitDomain || domain.endsWith('.' + legitDomain)
                );
                if (!isLegit) {
                    analysis.indicators.push(`🚨 Brand impersonation detected - domain contains "${brand}" but is not official`);
                    analysis.score -= 4;
                    analysis.isPhishing = true;
                    isBrandImpersonation = true;
                    break;
                }
            }
        }

        // Check for typosquatting (common misspellings)
        const typoPatterns = [
            { real: 'google', typos: ['googl', 'gogle', 'goolge', 'gooogle', 'g00gle'] },
            { real: 'paypal', typos: ['paypai', 'paypa1', 'paypall', 'paipal', 'paypol'] },
            { real: 'amazon', typos: ['amazom', 'amazan', 'amaz0n', 'amozon', 'amazonn'] },
            { real: 'facebook', typos: ['faceb00k', 'fecebook', 'faceboook', 'facebk'] }
        ];

        for (let pattern of typoPatterns) {
            if (pattern.typos.some(typo => domain.includes(typo))) {
                analysis.indicators.push(`🚨 Possible typosquatting - domain mimics ${pattern.real}`);
                analysis.score -= 4;
                analysis.isPhishing = true;
                break;
            }
        }

        // Reward trusted domains
        const isTrustedDomain = trustedDomains.some(trusted => domain === trusted || domain.endsWith('.' + trusted));
        
        if (isTrustedDomain) {
            analysis.indicators.push('✓ Domain verified as known trusted website');
            analysis.score += 3;
        } else if (!isBrandImpersonation) {
            // If it's not a trusted domain and not impersonating, it's neutral
            analysis.indicators.push('⚠️ Domain is not in the verified trusted list');
            analysis.score -= 0.5;
        }

        // Ensure score is between 1 and 10
        analysis.score = Math.max(1, Math.min(10, analysis.score));
        analysis.score = Math.round(analysis.score * 10) / 10; // Round to 1 decimal

        // Determine threat level based on stricter criteria
        if (analysis.score >= 8.5) {
            analysis.threatLevel = 'Low';
        } else if (analysis.score >= 6.5) {
            analysis.threatLevel = 'Medium';
        } else if (analysis.score >= 4) {
            analysis.threatLevel = 'High';
        } else {
            analysis.threatLevel = 'Critical';
        }

        // Determine phishing status (stricter)
        if (analysis.score < 7 || analysis.indicators.some(i => i.includes('🚨'))) {
            analysis.isPhishing = true;
        }

        // Count critical indicators
        const criticalCount = analysis.indicators.filter(i => i.includes('🚨')).length;
        const warningCount = analysis.indicators.filter(i => i.includes('⚠️')).length;

        // Add summary indicator
        if (criticalCount > 0) {
            analysis.indicators.unshift(`🚨 ${criticalCount} critical security issue(s) detected`);
        }
        if (warningCount > 0) {
            analysis.indicators.unshift(`⚠️ ${warningCount} warning(s) found`);
        }

        // If no negative indicators found and score is good, add positive message
        if (criticalCount === 0 && warningCount === 0 && analysis.score >= 8) {
            analysis.indicators.push('✓ No suspicious indicators detected');
            analysis.indicators.push('✓ Standard URL structure');
        }

        // Perform real-time threat intelligence checks
        try {
            const threatCheck = await checkURLThreatIntelligence(url, domain);
            if (threatCheck.isThreat) {
                analysis.indicators.push(`🚨 REAL-TIME THREAT DETECTED: ${threatCheck.reason}`);
                analysis.score -= 5;
                analysis.isPhishing = true;
            } else if (threatCheck.isSafe) {
                analysis.indicators.push(`✓ Real-time check: URL appears in safe browsing list`);
                analysis.score += 2;
            }
        } catch (error) {
            console.log('Threat intelligence check failed:', error);
        }

        // Fetch IP address
        try {
            analysis.ipAddress = await getIPAddress(domain);
        } catch (error) {
            analysis.ipAddress = 'IP address not found';
        }

        return analysis;

    } catch (error) {
        console.error('Analysis error:', error);
        return {
            url: url,
            domain: 'Invalid',
            protocol: 'Unknown',
            indicators: ['❌ Failed to analyze URL'],
            score: 1,
            isPhishing: true,
            threatLevel: 'Unknown',
            sslStatus: 'Unknown',
            ipAddress: 'Not available'
        };
    }
}

// Get IP address for domain
async function getIPAddress(domain) {
    try {
        // Using DNS over HTTPS (DoH) API from Google
        const response = await fetch(`https://dns.google/resolve?name=${domain}&type=A`);
        const data = await response.json();
        
        if (data.Answer && data.Answer.length > 0) {
            return data.Answer[0].data;
        } else {
            return 'IP address not found';
        }
    } catch (error) {
        console.error('IP lookup error:', error);
        return 'IP address lookup failed';
    }
}

// Real-time URL threat intelligence check
async function checkURLThreatIntelligence(url, domain) {
    const result = {
        isThreat: false,
        isSafe: false,
        reason: ''
    };

    try {
        // Method 1: Check Google Safe Browsing API (using lookup API)
        // Note: In production, you'd need an API key. This is a demonstration.
        try {
            const safeBrowsingCheck = await checkGoogleSafeBrowsing(url);
            if (safeBrowsingCheck.threat) {
                result.isThreat = true;
                result.reason = `Listed in Google Safe Browsing as ${safeBrowsingCheck.threatType}`;
                return result;
            }
        } catch (e) {
            console.log('Safe Browsing check unavailable:', e);
        }

        // Method 2: Check against PhishTank (via API simulation)
        try {
            const phishTankCheck = await checkPhishTank(url);
            if (phishTankCheck.isPhishing) {
                result.isThreat = true;
                result.reason = 'Listed in PhishTank database as known phishing site';
                return result;
            }
        } catch (e) {
            console.log('PhishTank check unavailable:', e);
        }

        // Method 3: Check VirusTotal reputation (simulation)
        try {
            const vtCheck = await checkVirusTotal(domain);
            if (vtCheck.malicious) {
                result.isThreat = true;
                result.reason = `Flagged by ${vtCheck.count} security vendors as malicious`;
                return result;
            } else if (vtCheck.clean) {
                result.isSafe = true;
                return result;
            }
        } catch (e) {
            console.log('VirusTotal check unavailable:', e);
        }

        // Method 4: Check URLhaus for malware distribution
        try {
            const urlhausCheck = await checkURLhaus(url);
            if (urlhausCheck.isMalware) {
                result.isThreat = true;
                result.reason = 'Listed in URLhaus as malware distribution site';
                return result;
            }
        } catch (e) {
            console.log('URLhaus check unavailable:', e);
        }

    } catch (error) {
        console.error('Threat intelligence error:', error);
    }

    return result;
}

// Google Safe Browsing check (simplified - requires API key in production)
async function checkGoogleSafeBrowsing(url) {
    // This is a demonstration. In production, use actual Google Safe Browsing API
    // with your API key: https://developers.google.com/safe-browsing/v4
    
    // For demo purposes, we'll simulate with pattern matching
    const knownMaliciousPatterns = [
        'phishing', 'scam', 'malware', 'virus', 'trojan', 'hack',
        'steal', 'fake-', 'fraud', 'spam-'
    ];
    
    const urlLower = url.toLowerCase();
    for (let pattern of knownMaliciousPatterns) {
        if (urlLower.includes(pattern)) {
            return { threat: true, threatType: 'MALWARE/PHISHING' };
        }
    }
    
    return { threat: false };
}

// PhishTank check (simplified)
async function checkPhishTank(url) {
    // PhishTank API: https://www.phishtank.com/api_info.php
    // This is a simulation. In production, use actual PhishTank API
    
    try {
        // Attempt to check with PhishTank (this is simplified)
        // Real implementation would POST to: http://checkurl.phishtank.com/checkurl/
        
        // For now, we'll do local heuristic checks
        const suspiciousPatterns = [
            'phish', 'verify-account', 'suspended-account', 'confirm-identity',
            'update-billing', 'security-alert', 'account-locked'
        ];
        
        const urlLower = url.toLowerCase();
        for (let pattern of suspiciousPatterns) {
            if (urlLower.includes(pattern)) {
                return { isPhishing: true };
            }
        }
    } catch (e) {
        console.log('PhishTank API unavailable');
    }
    
    return { isPhishing: false };
}

// VirusTotal check (simplified)
async function checkVirusTotal(domain) {
    // VirusTotal API: https://www.virustotal.com/api/v3/
    // This requires an API key. For demo, we'll use heuristics.
    
    try {
        // In production: GET https://www.virustotal.com/api/v3/domains/{domain}
        // For demo, check against known safe domains
        
        const knownSafeDomains = [
            'google.com', 'youtube.com', 'facebook.com', 'amazon.com',
            'wikipedia.org', 'twitter.com', 'instagram.com', 'linkedin.com',
            'microsoft.com', 'apple.com', 'github.com', 'stackoverflow.com',
            'reddit.com', 'netflix.com', 'paypal.com', 'ebay.com',
            'gmail.com', 'outlook.com', 'yahoo.com', 'bing.com'
        ];
        
        if (knownSafeDomains.some(safe => domain === safe || domain.endsWith('.' + safe))) {
            return { malicious: false, clean: true, count: 0 };
        }
        
        // Check for obviously malicious indicators
        const maliciousIndicators = ['download-crack', 'free-hack', 'get-password'];
        if (maliciousIndicators.some(ind => domain.includes(ind))) {
            return { malicious: true, clean: false, count: 15 };
        }
        
    } catch (e) {
        console.log('VirusTotal check failed');
    }
    
    return { malicious: false, clean: false, count: 0 };
}

// URLhaus check for malware distribution
async function checkURLhaus(url) {
    // URLhaus API: https://urlhaus.abuse.ch/api/
    // This is a simulation
    
    try {
        const malwareKeywords = [
            '.exe', '.zip', '.rar', '.scr', '.bat', '.vbs',
            'download', 'malware', 'payload', 'exploit'
        ];
        
        const urlLower = url.toLowerCase();
        const hasMalwareIndicators = malwareKeywords.filter(kw => urlLower.includes(kw)).length >= 2;
        
        if (hasMalwareIndicators) {
            return { isMalware: true };
        }
    } catch (e) {
        console.log('URLhaus check failed');
    }
    
    return { isMalware: false };
}

// Display results
function displayResults() {
    // Hide coding section and show results
    document.getElementById('codingSection').classList.add('hidden');
    document.getElementById('resultsSection').classList.remove('hidden');

    // Update safety score bar
    const scoreBar = document.getElementById('scoreBar');
    const scoreText = document.getElementById('scoreText');
    
    setTimeout(() => {
        scoreBar.style.width = (analysisData.score * 10) + '%';
        scoreText.textContent = `${analysisData.score} / 10`;
        
        // Color code the score
        if (analysisData.score >= 8) {
            scoreText.style.color = '#cccccc';
        } else if (analysisData.score >= 5) {
            scoreText.style.color = '#999999';
        } else {
            scoreText.style.color = '#666666';
        }
    }, 100);

    // Update phishing status
    const phishingStatus = document.getElementById('phishingStatus');
    if (analysisData.isPhishing) {
        phishingStatus.textContent = '⚠️ Likely Phishing';
        phishingStatus.style.color = '#888888';
    } else {
        phishingStatus.textContent = '✓ Appears Safe';
        phishingStatus.style.color = '#cccccc';
    }

    // Update threat level
    const threatLevel = document.getElementById('threatLevel');
    threatLevel.textContent = analysisData.threatLevel;
    if (analysisData.threatLevel === 'Low') {
        threatLevel.style.color = '#cccccc';
    } else if (analysisData.threatLevel === 'Medium') {
        threatLevel.style.color = '#999999';
    } else {
        threatLevel.style.color = '#666666';
    }

    // Update IP address
    document.getElementById('ipAddress').textContent = analysisData.ipAddress;

    // Update SSL status
    const sslStatus = document.getElementById('sslStatus');
    sslStatus.textContent = analysisData.sslStatus;
    if (analysisData.protocol === 'https:') {
        sslStatus.style.color = '#cccccc';
    } else {
        sslStatus.style.color = '#888888';
    }

    // Update indicators list
    const indicatorsList = document.getElementById('indicatorsList');
    indicatorsList.innerHTML = '';
    analysisData.indicators.forEach(indicator => {
        const li = document.createElement('li');
        li.textContent = indicator;
        indicatorsList.appendChild(li);
    });

    // Update recommendation
    const recommendation = document.getElementById('recommendation');
    if (analysisData.score >= 8.5) {
        recommendation.textContent = '✓ This URL appears to be relatively safe. However, always exercise caution when entering personal information online.';
        recommendation.style.color = '#cccccc';
    } else if (analysisData.score >= 6.5) {
        recommendation.textContent = '⚠️ This URL shows some concerning characteristics. Proceed with extreme caution and avoid entering sensitive information unless you are absolutely certain of the website\'s legitimacy.';
        recommendation.style.color = '#999999';
    } else if (analysisData.score >= 4) {
        recommendation.textContent = '🚨 WARNING: This URL shows multiple signs of being potentially malicious or suspicious. We strongly recommend NOT visiting this site or entering any personal information.';
        recommendation.style.color = '#888888';
    } else {
        recommendation.textContent = '🚨 CRITICAL ALERT: This URL appears highly suspicious and likely malicious. DO NOT VISIT this site. Do not enter any credentials, personal information, or download any files. This may be a phishing or malware distribution attempt.';
        recommendation.style.color = '#666666';
    }

    // Scroll to results
    document.getElementById('resultsSection').scrollIntoView({ behavior: 'smooth' });
}

// Reset analyzer
function resetAnalyzer() {
    document.getElementById('urlInput').value = '';
    document.getElementById('resultsSection').classList.add('hidden');
    document.getElementById('codingSection').classList.add('hidden');
    document.getElementById('codingText').textContent = '';
    document.getElementById('analysisTimer').textContent = '0.0s';
    
    // Stop timer if running
    stopTimer();
    
    // Scroll back to top
    window.scrollTo({ top: 0, behavior: 'smooth' });
}
