pipeline {
    agent any

    parameters {
        string(name: 'API_PORT', defaultValue: '8000', description: 'Local port for EuroShield SEPA Demo REST API')
        string(name: 'JMETER_THREADS', defaultValue: '25', description: 'Concurrent Apache JMeter virtual users')
        string(name: 'JMETER_RAMP_UP', defaultValue: '5', description: 'JMeter ramp-up period (seconds)')
        string(name: 'JMETER_LOOPS', defaultValue: '10', description: 'Iterations per virtual user')
        booleanParam(name: 'SIMULATE_BOLA_VULN', defaultValue: false, description: 'Inject intentional OWASP API1 BOLA fault to verify gate blocks release')
        string(name: 'SIMULATE_LATENCY_MS', defaultValue: '0', description: 'Inject artificial latency (e.g. 600) to verify p95 SLA gate blocks release')
    }

    options {
        timestamps()
        ansiColor('xterm')
        timeout(time: 15, unit: 'MINUTES')
        disableConcurrentBuilds()
    }

    environment {
        API_BASE_URL             = "http://127.0.0.1:${params.API_PORT}"
        SIMULATE_BOLA_VULN       = "${params.SIMULATE_BOLA_VULN}"
        SIMULATE_LATENCY_MS      = "${params.SIMULATE_LATENCY_MS}"
        PYTHONUNBUFFERED         = '1'
    }

    stages {
        stage('1. Bootstrap Toolchain') {
            steps {
                sh '''
                    python3 -m venv .venv
                    . .venv/bin/activate
                    pip install --upgrade pip -r requirements.txt
                    npm ci --no-audit --no-fund
                    python -c "from scripts.run_jmeter import ensure_jmeter_binary; print('JMeter:', ensure_jmeter_binary())"
                '''
            }
        }

        stage('2. Static Lint & Unit Tests') {
            steps {
                sh '''
                    . .venv/bin/activate
                    python -m ruff check demo-api security scripts
                    python -m pytest -v
                '''
            }
        }

        stage('3. Start EuroShield SEPA Demo API') {
            steps {
                sh '''
                    . .venv/bin/activate
                    nohup python -m uvicorn app.main:app --app-dir demo-api --host 127.0.0.1 --port "${API_PORT}" --no-server-header > demo-api.log 2>&1 &
                    echo $! > demo-api.pid
                    python -c "import sys; from scripts.api_server_helper import wait_for_api; sys.exit(0 if wait_for_api('${API_BASE_URL}', 20) else 1)"
                '''
            }
        }

        stage('4. Parallel QA Verification Layers') {
            parallel {
                stage('4A. Functional & Contract (Newman)') {
                    steps {
                        sh '''
                            . .venv/bin/activate
                            python scripts/run_newman.py --base-url "${API_BASE_URL}" --skip-server-spawn
                        '''
                    }
                }
                stage('4B. Load & Performance (JMeter 5.6)') {
                    steps {
                        sh '''
                            . .venv/bin/activate
                            python scripts/run_jmeter.py \
                                --base-url "${API_BASE_URL}" \
                                --threads "${JMETER_THREADS}" \
                                --ramp-up "${JMETER_RAMP_UP}" \
                                --loops "${JMETER_LOOPS}" \
                                --skip-server-spawn
                        '''
                    }
                }
                stage('4C. OWASP API Security Top 10') {
                    steps {
                        sh '''
                            . .venv/bin/activate
                            python security/owasp_api_scanner.py --base-url "${API_BASE_URL}" --skip-server-spawn
                        '''
                    }
                }
            }
        }

        stage('5. Enforce Unified SLA Quality Gate') {
            steps {
                sh '''
                    . .venv/bin/activate
                    python scripts/evaluate_sla.py --layers functional,performance,security
                '''
            }
        }
    }

    post {
        always {
            sh '''
                if [ -f demo-api.pid ]; then
                    kill "$(cat demo-api.pid)" 2>/dev/null || true
                    rm -f demo-api.pid
                fi
            '''
            junit allowEmptyResults: true, testResults: 'reports/newman/newman-junit.xml'
            archiveArtifacts artifacts: 'reports/**/*', allowEmptyArchive: true

            publishHTML(target: [
                allowMissing: true,
                alwaysLinkToLastBuild: true,
                keepAll: true,
                reportDir: 'reports/quality-gate',
                reportFiles: 'quality-gate-dashboard.html',
                reportName: '1. Unified Quality Gate Dashboard'
            ])
            publishHTML(target: [
                allowMissing: true,
                alwaysLinkToLastBuild: true,
                keepAll: true,
                reportDir: 'reports/newman',
                reportFiles: 'newman-report.html',
                reportName: '2. Newman htmlextra Contract Report'
            ])
            publishHTML(target: [
                allowMissing: true,
                alwaysLinkToLastBuild: true,
                keepAll: true,
                reportDir: 'reports/jmeter/html-dashboard',
                reportFiles: 'index.html',
                reportName: '3. Apache JMeter Load Dashboard'
            ])
            publishHTML(target: [
                allowMissing: true,
                alwaysLinkToLastBuild: true,
                keepAll: true,
                reportDir: 'reports/security',
                reportFiles: 'security-report.html',
                reportName: '4. OWASP API Security Audit'
            ])
        }
    }
}
