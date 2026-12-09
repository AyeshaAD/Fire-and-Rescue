// NOTE — container engine is Podman on this VM, not Docker.
// Docker cannot execute containers here (runc setns + libnetwork are
// blocked: nested VM, no NET_ADMIN, no cgroup delegation). Podman +
// crun + --network host works. The Dockerfiles are unchanged and the
// images are Docker-format; on a normal machine `docker build` /
// `docker run` work as the README documents. `podman exec` does NOT
// work here (setns blocked), so seeding is done in the start command
// where needed, and the smoke test curls localhost from the agent.
// Jenkins CI pipeline for the Fire Station Management System
// (Lahore Fire & Rescue Service — owner: Ayesha Fatima, SAP 70187440).
// Stages: Checkout -> Test -> Docker Build -> Smoke Test -> Archive.
// No qa_test.py exists in this repo, so the Test stage is a syntax/import
// check (see README "CI (Jenkins)").
pipeline {
    agent any

    environment {
        // Proxy for pip/curl on this VM (local forwarding proxy).
        HTTP_PROXY = 'http://127.0.0.1:8888'
        HTTPS_PROXY = 'http://127.0.0.1:8888'
        NO_PROXY = 'localhost,127.0.0.1'
        IMAGE_NAME = 'fire-station:latest'
        CONTAINER_NAME = 'fire-station-test'
    }

    stages {
        stage('Checkout') {
            steps {
                git url: 'file:///home/hatch/workspace/projects/fire-station', branch: 'main'
            }
        }

        stage('Test') {
            steps {
                sh 'python3 -m pip wheel --no-cache-dir -w vendor -r requirements.txt'
                sh 'python3 -m pip install --break-system-packages -r requirements.txt'
                sh 'python3 -m py_compile app.py > test.log 2>&1 && python3 -c "import app" >> test.log 2>&1'
            }
        }

        stage('Image Build') {
            steps {
                sh 'podman build --network host -t fire-station:latest .'
            }
        }

        stage('Smoke Test') {
            steps {
                // Podman + --network host: the app answers on
                // http://localhost:5006/ and the smoke test is a plain
                // curl from the agent. No exec into the container.
                sh '''
                    podman rm -f fire-station-test || true
                    podman run -d --network host --name fire-station-test fire-station:latest sh -c "python3 seed.py && exec gunicorn --bind 0.0.0.0:5006 --workers 1 app:app"
                    for i in $(seq 1 30); do
                        if curl -fs http://localhost:5006/ > /dev/null 2>&1; then
                            echo "UP after ${i}s"
                            break
                        fi
                        sleep 1
                    done
                    curl -f http://localhost:5006/ -o smoke.html || { echo "smoke test FAILED"; podman logs fire-station-test || true; exit 1; }
                    echo "Smoke test passed: HTTP 200 on /"
                '''
            }
        }

        stage('Archive') {
            steps {
                archiveArtifacts artifacts: 'test.log', allowEmptyArchive: true
            }
        }
    }

    post {
        always {
            sh 'podman stop fire-station-test || true; podman rm fire-station-test || true'
        }
    }
}
