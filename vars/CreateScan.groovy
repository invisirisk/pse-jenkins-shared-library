// vars/CreateScan.groovy
import groovy.json.JsonSlurper
import groovy.json.JsonOutput

def call() {
    try {
        echo "Starting VB scan initialization..."
        
        // Step 1: Export VB Environment Variables
        exportVBEnvironmentVariables()
        
        // Step 2: Create SBOM Scan
        createSBOMScan()
        
        // Step 3: Pull VB Image
        pullVBImage()
        
        return env.SCAN_ID
    } catch (Exception e) {
        echo "Error in CreateScan: ${e.message}"
        error "VB scan initialization failed: ${e.message}"
    }
}

private void exportVBEnvironmentVariables() {
    echo "Exporting VB Environment Variables..."
    
    // Validate VB API environment variables
    def apiUrl = env.VB_API_URL ?: env.API_URL
    def apiKey = env.VB_API_KEY ?: env.IR_TOKEN
    if (!apiUrl || !apiKey) {
        error "Missing required variables: VB_API_URL or API_URL, and VB_API_KEY or IR_TOKEN"
    }
    env.VB_API_URL = apiUrl.endsWith('/') ? apiUrl : "${apiUrl}/"
    env.VB_API_KEY = apiKey
    
    def api_url = "${env.VB_API_URL}utilityapi/v1/registry?api_key=${env.VB_API_KEY}"
    
    def response = httpRequest(
        url: api_url,
        wrapAsMultipart: false,
        validResponseCodes: '200',
        quiet: true
    )
    
    def json = new JsonSlurper().parseText(response.content)
    
    if (!json.data) {
        error "No data received from registry API"
    }
    
    // Decode Base64 data
    byte[] decodedBytes = json.data.decodeBase64()
    String decodedString = new String(decodedBytes)
    def decodedData = new JsonSlurper().parseText(decodedString)
    
    // Set environment variables
    env.ECR_USERNAME = decodedData.username
    env.ECR_TOKEN = decodedData.password
    env.ECR_REGION = decodedData.region
    env.ECR_REGISTRY_ID = decodedData.registry_id
    
    echo "Successfully exported ECR environment variables"
}

private void createSBOMScan() {
    echo "Creating SBOM Scan..."
    
    def response = httpRequest(
        url: "${env.VB_API_URL}utilityapi/v1/scan",
        httpMode: 'POST',
        contentType: 'APPLICATION_JSON',
        requestBody: JsonOutput.toJson(scanRequest()),
        validResponseCodes: '100:599',
        quiet: true
    )
    
    def jsonResponse = parseJson(response.content)
    
    if (response.status < 200 || response.status > 299 || !jsonResponse.data?.scan_id) {
        def reason = jsonResponse.detail ?: jsonResponse.message ?: 'no scan_id in the API response'
        error "Failed to create scan (HTTP ${response.status}): ${reason}"
    }
    
    env.SCAN_ID = jsonResponse.data.scan_id
    echo "Successfully created SBOM scan with ID: ${env.SCAN_ID}"
}

private Map scanRequest() {
    def runId = env.BUILD_TAG ?: env.BUILD_NUMBER
    def request = [
        api_key: env.VB_API_KEY,
        provider: 'jenkins',
        run_id: runId,
        external_run_id: runId,
        workflow_name: env.JOB_NAME,
        run_url: env.BUILD_URL,
        provider_url: env.JENKINS_URL,
        repository_name: env.JOB_NAME,
        scm_origin: env.GIT_URL,
        scm_branch: env.BRANCH_NAME ?: env.GIT_BRANCH,
        scm_commit: env.GIT_COMMIT,
        external_job_id: env.JOB_NAME,
        job_name: env.JOB_NAME,
        job_url: env.BUILD_URL
    ]
    return request.findAll { it.value }
}

private Map parseJson(String content) {
    if (!content) {
        return [:]
    }
    try {
        def parsed = new JsonSlurper().parseText(content)
        return parsed instanceof Map ? parsed : [:]
    } catch (Exception e) {
        return [:]
    }
}

private void pullVBImage() {
    echo "Pulling VB Image..."
    
    // Validate required environment variables
    def required = ['ECR_USERNAME', 'ECR_TOKEN', 'ECR_REGISTRY_ID', 'ECR_REGION']
    def missing = required.findAll { !env[it] }
    if (missing) {
        error "Missing required ECR environment variables: ${missing.join(', ')}"
    }
    
    // Execute docker login
    def loginResult = sh(
        script: """
            docker login -u ${env.ECR_USERNAME} \
            -p ${env.ECR_TOKEN} \
            ${env.ECR_REGISTRY_ID}.dkr.ecr.${env.ECR_REGION}.amazonaws.com
        """,
        returnStatus: true
    )
    
    if (loginResult != 0) {
        error "Failed to login to ECR registry"
    }
    
    echo "Successfully logged into ECR registry"
}