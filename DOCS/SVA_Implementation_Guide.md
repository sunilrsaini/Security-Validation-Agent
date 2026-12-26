# Sentinel Security Validation (SVA) - Implementation Guide

**Version**: 1.0  
**Date**: 2024  
**Audience**: Platform Engineers, DevOps, Security Team, Project Managers

---

## Table of Contents

1. Implementation Overview
2. Phase-by-Phase Roadmap
3. Infrastructure & Deployment
4. Configuration & Setup
5. Pilot Program
6. Rollout & Scaling
7. Training & Documentation
8. Success Metrics & KPIs
9. Troubleshooting & Support
10. Appendix: Technical References

---

## Part 1: Implementation Overview

### Project Goals
1. **Deploy Sentinel** to Orange production Kubernetes infrastructure
2. **Onboard 3-5 pilot applications** with successful security validation
3. **Establish governance** for security review and release decision
4. **Create operational procedures** for administration and maintenance
5. **Achieve measurable value** in security efficiency and quality

### Success Criteria
- Platform stable and performant in production
- Pilot projects demonstrating value and team adoption
- False positive rate <20%
- Average scan time <10 minutes
- 90% uptime SLA
- Complete audit trail of all actions

### Stakeholders & Responsibilities

| Role | Responsibility | Time Commitment |
|---|---|---|
| **Project Sponsor** | Executive support, budget, escalation | 0.25 FTE |
| **Platform Lead** | Overall coordination, timeline, risk | 0.5 FTE |
| **DevOps/Infrastructure** | Kubernetes, database, networking | 0.5 FTE |
| **Security Engineering** | Rules, scanning domains, governance | 0.5 FTE |
| **Backend Developer** | Configuration, integration, troubleshooting | 0.5 FTE |
| **Security Team Lead** | Pilot feedback, process definition | 0.25 FTE |
| **Communications** | Training materials, documentation | 0.25 FTE |

---

## Part 2: Phase-by-Phase Roadmap

### Phase 1: Foundation & Deployment (Months 1-2)

#### Week 1-2: Planning & Preparation
- [ ] Secure executive approval and budget
- [ ] Kick off project team
- [ ] Reserve Kubernetes namespace and resources
- [ ] Request database capacity
- [ ] Identify infrastructure contacts
- [ ] Review existing system documentation

**Deliverables**: Project charter, resource allocation, infrastructure plan

#### Week 3-4: Infrastructure Setup
- [ ] Create Kubernetes namespace (e.g., `sentinel-prod`)
- [ ] Provision PostgreSQL database
- [ ] Configure persistent volume for workspaces
- [ ] Set up NGINX Ingress controller
- [ ] Configure TLS certificates
- [ ] Set up network policies and security groups
- [ ] Configure RBAC for deployments

**Deliverables**: Infrastructure ready, network diagram, security audit

#### Week 5-6: Application Deployment
- [ ] Review Kubernetes manifests
- [ ] Customize for Orange environment
- [ ] Deploy frontend service
- [ ] Deploy backend service
- [ ] Deploy database operator/instance
- [ ] Configure application settings
- [ ] Test basic connectivity

**Deliverables**: Deployed application, access credentials, deployment guide

#### Week 7-8: Security & Configuration
- [ ] Configure authentication (LDAP/SSO)
- [ ] Set up TLS certificates
- [ ] Configure RBAC and roles
- [ ] Enable audit logging
- [ ] Set up monitoring and alerting
- [ ] Conduct security review
- [ ] Document security controls

**Deliverables**: Security configuration, audit logging, monitoring dashboards

#### Week 9-10: Testing & Stabilization
- [ ] Smoke testing of all services
- [ ] Performance testing
- [ ] Backup and recovery testing
- [ ] Failover testing
- [ ] Load testing
- [ ] Bug fixes and stabilization

**Deliverables**: Test report, operational procedures, incident runbooks

#### Week 11: Team Training
- [ ] Train security team (1 day)
- [ ] Train operations team (0.5 day)
- [ ] Train project owners/pilots (0.5 day)
- [ ] Prepare training materials
- [ ] Create user documentation

**Deliverables**: Training materials, user guides, video tutorials

#### Week 12: Go-Live Preparation
- [ ] Final pre-production testing
- [ ] Backup database
- [ ] Dry-run pilot onboarding
- [ ] Prepare incident response procedures
- [ ] Schedule go-live
- [ ] Notify stakeholders

**Deliverables**: Go-live plan, rollback procedures, communication plan

### Phase 2: Pilot Program (Months 2-3)

#### Week 1-2: Pilot Onboarding
- [ ] Onboard Application 1 (select high-priority or representative project)
  - Repository configuration
  - Project metadata entry
  - Security domain selection
  - Team assignments
- [ ] Run initial scan
- [ ] Review findings
- [ ] Gather feedback from project team

**Deliverables**: First successful scan, finding report, team feedback

#### Week 3-4: Pilot Scanning & Feedback
- [ ] Onboard Applications 2-5
- [ ] Run scans on all pilot projects
- [ ] Triage and assign findings
- [ ] Collect team feedback
- [ ] Document issues and improvements
- [ ] Refine scanning rules based on feedback

**Deliverables**: Pilot status report, issue log, rule refinements

#### Week 5-6: Rule Tuning & Optimization
- [ ] Analyze false positive patterns
- [ ] Adjust rules and thresholds
- [ ] Validate gate recommendations
- [ ] Test remediation workflow
- [ ] Optimize scan performance
- [ ] Document rule configurations

**Deliverables**: Tuned rule set, performance baseline, pilot retrospective

#### Week 7: Process Validation
- [ ] Validate findings are accurate (security review)
- [ ] Validate remediation workflow works
- [ ] Validate gate recommendations align with business risk
- [ ] Validate RBAC and access controls
- [ ] Validate audit logging completeness

**Deliverables**: Process validation report, approval for rollout

### Phase 3: Gradual Rollout (Months 4-6)

#### Month 4: Wave 1 - Initial Rollout
- [ ] Onboard 5-10 additional applications
- [ ] Monitor for issues and support teams
- [ ] Continue rule refinement
- [ ] Collect metrics and KPIs
- [ ] Provide support and training as needed

**Deliverables**: Wave 1 status, metrics report, issue log

#### Month 5: Wave 2 - Expansion
- [ ] Onboard 10-20 additional applications
- [ ] Integrate with Orange CI/CD (advisory mode)
- [ ] Begin establishing governance procedures
- [ ] Develop compliance reporting templates
- [ ] Scale infrastructure if needed

**Deliverables**: Wave 2 status, CI/CD integration plan, compliance templates

#### Month 6: Full Rollout Preparation
- [ ] Onboard remaining applications (target: 30-50 projects)
- [ ] Full CI/CD integration
- [ ] Enable release gate blocking (after thorough testing)
- [ ] Establish escalation procedures
- [ ] Optimize infrastructure and performance
- [ ] Prepare governance documentation

**Deliverables**: Full rollout plan, governance procedures, training completion

### Phase 4: Optimization & Continuous Improvement (Month 6+)

#### Ongoing Activities
- [ ] Monitor metrics and KPIs
- [ ] Regular rule and signature updates
- [ ] External scanner integrations (if planned)
- [ ] Advanced feature enablement
- [ ] User feedback and improvement cycles
- [ ] Compliance audit and adjustments

**Deliverables**: Monthly/quarterly reports, rule updates, feature releases

---

## Part 3: Infrastructure & Deployment

### Prerequisites
- Kubernetes cluster (1.24+) with sufficient capacity
- PostgreSQL 14+ (or Percona Operator)
- NGINX Ingress Controller
- TLS certificates or cert-manager
- Git access to scan repositories
- LDAP/SSO for authentication (optional but recommended)

### Kubernetes Manifests

#### Namespace & RBAC
```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: sentinel-prod

---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: sentinel-backend
  namespace: sentinel-prod

---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: sentinel-pod-reader
  namespace: sentinel-prod
rules:
- apiGroups: [""]
  resources: ["pods", "pods/logs"]
  verbs: ["get", "list", "watch"]

---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: sentinel-pod-reader-binding
  namespace: sentinel-prod
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: sentinel-pod-reader
subjects:
- kind: ServiceAccount
  name: sentinel-backend
  namespace: sentinel-prod
```

#### PostgreSQL (using Percona Operator)
```yaml
apiVersion: psmdb.percona.com/v1
kind: PerconaServerMongoDB  # Note: Use appropriate PostgreSQL operator
metadata:
  name: sentinel-db
  namespace: sentinel-prod
spec:
  replicas: 3
  image: percona/percona-server-mongodb:6.0
  resources:
    requests:
      memory: "4Gi"
      cpu: "2"
    limits:
      memory: "8Gi"
      cpu: "4"
  storage:
    engine: wiredTiger
    wiredTiger:
      collectionConfig:
        blockCompressor: snappy
    inMemory:
      engineConfig:
        inMemorySizeGB: 2
  backup:
    enabled: true
    image: percona/percona-server-mongodb-operator:latest
    schedule:
      - name: weekly-full
        schedule: "0 0 * * 0"
        backupObject:
          name: sentinel-weekly-backup
```

#### Backend Deployment
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sentinel-backend
  namespace: sentinel-prod
spec:
  replicas: 2
  selector:
    matchLabels:
      app: sentinel-backend
  template:
    metadata:
      labels:
        app: sentinel-backend
    spec:
      serviceAccountName: sentinel-backend
      containers:
      - name: backend
        image: sentinel-backend:latest
        imagePullPolicy: Always
        ports:
        - containerPort: 8080
          name: http
        env:
        - name: DATABASE_URL
          valueFrom:
            secretKeyRef:
              name: sentinel-db-connection
              key: url
        - name: ENVIRONMENT
          value: "production"
        - name: LOG_LEVEL
          value: "INFO"
        resources:
          requests:
            memory: "2Gi"
            cpu: "1"
          limits:
            memory: "4Gi"
            cpu: "2"
        livenessProbe:
          httpGet:
            path: /health
            port: 8080
          initialDelaySeconds: 30
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
          initialDelaySeconds: 10
          periodSeconds: 5
        volumeMounts:
        - name: workspace
          mountPath: /code/data
        - name: config
          mountPath: /etc/sentinel
          readOnly: true
      volumes:
      - name: workspace
        persistentVolumeClaim:
          claimName: sentinel-workspace
      - name: config
        configMap:
          name: sentinel-config

---
apiVersion: v1
kind: Service
metadata:
  name: sentinel-backend
  namespace: sentinel-prod
spec:
  selector:
    app: sentinel-backend
  ports:
  - port: 80
    targetPort: 8080
    protocol: TCP
  type: ClusterIP

---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: sentinel-workspace
  namespace: sentinel-prod
spec:
  accessModes:
    - ReadWriteOnce
  storageClassName: standard
  resources:
    requests:
      storage: 100Gi
```

#### Frontend Deployment
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sentinel-frontend
  namespace: sentinel-prod
spec:
  replicas: 2
  selector:
    matchLabels:
      app: sentinel-frontend
  template:
    metadata:
      labels:
        app: sentinel-frontend
    spec:
      containers:
      - name: frontend
        image: sentinel-frontend:latest
        imagePullPolicy: Always
        ports:
        - containerPort: 80
          name: http
        resources:
          requests:
            memory: "512Mi"
            cpu: "250m"
          limits:
            memory: "1Gi"
            cpu: "500m"
        livenessProbe:
          httpGet:
            path: /
            port: 80
          initialDelaySeconds: 10
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /
            port: 80
          initialDelaySeconds: 5
          periodSeconds: 5

---
apiVersion: v1
kind: Service
metadata:
  name: sentinel-frontend
  namespace: sentinel-prod
spec:
  selector:
    app: sentinel-frontend
  ports:
  - port: 80
    targetPort: 80
    protocol: TCP
  type: ClusterIP
```

#### Ingress Configuration
```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: sentinel-ingress
  namespace: sentinel-prod
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    nginx.ingress.kubernetes.io/force-ssl-redirect: "true"
spec:
  ingressClassName: nginx
  tls:
  - hosts:
    - sentinel.orange.com
    - api.sentinel.orange.com
    secretName: sentinel-tls
  rules:
  - host: sentinel.orange.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: sentinel-frontend
            port:
              number: 80
  - host: api.sentinel.orange.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: sentinel-backend
            port:
              number: 80
```

### Deployment Steps

1. **Create namespace and RBAC**
   ```bash
   kubectl apply -f namespace-rbac.yaml
   ```

2. **Create secrets for credentials**
   ```bash
   kubectl create secret generic sentinel-db-connection \
     --from-literal=url=postgresql://user:password@sentinel-db:5432/sentinel \
     -n sentinel-prod
   ```

3. **Deploy database**
   ```bash
   kubectl apply -f postgresql-deployment.yaml
   ```

4. **Wait for database to be ready**
   ```bash
   kubectl wait --for=condition=ready pod \
     -l app=sentinel-db -n sentinel-prod --timeout=300s
   ```

5. **Run database migrations**
   ```bash
   kubectl run -it --rm migrate-job \
     --image=sentinel-backend:latest \
     --restart=Never -n sentinel-prod \
     -- python -m alembic upgrade head
   ```

6. **Deploy backend and frontend**
   ```bash
   kubectl apply -f backend-deployment.yaml
   kubectl apply -f frontend-deployment.yaml
   ```

7. **Configure Ingress**
   ```bash
   kubectl apply -f ingress.yaml
   ```

8. **Verify deployment**
   ```bash
   kubectl get pods -n sentinel-prod
   kubectl get ingress -n sentinel-prod
   kubectl logs -f deployment/sentinel-backend -n sentinel-prod
   ```

---

## Part 4: Configuration & Setup

### Environment Configuration

Create `sentinel-config.yaml`:
```yaml
SENTINEL_ENVIRONMENT: production
SENTINEL_LOG_LEVEL: INFO
SENTINEL_DB_POOL_SIZE: 20
SENTINEL_WORKER_THREADS: 4
SENTINEL_SCAN_TIMEOUT: 600
SENTINEL_MAX_FINDINGS_PER_SCAN: 5000
SENTINEL_ENABLE_AUDIT_LOGGING: true
SENTINEL_ENABLE_SSE_STREAMING: true
GIT_CLONE_TIMEOUT: 300
GIT_WORKSPACE_PATH: /code/data/workspaces
SCANNING_ENABLE_SOURCE_CODE_ANALYSIS: true
SCANNING_ENABLE_DEPENDENCY_ANALYSIS: true
SCANNING_ENABLE_SECRETS_SCANNING: true
SCANNING_ENABLE_CONFIG_ANALYSIS: true
COMPLIANCE_CHECKLIST_MAPPING: true
```

### Database Initialization

```bash
# Connect to database
kubectl exec -it postgresql-0 -n sentinel-prod -- psql -U sentinel

# Run migrations
psql> \c sentinel
psql> \i /app/migrations/001_initial_schema.sql
psql> \i /app/seed_data/default_rules.sql
psql> \i /app/seed_data/compliance_catalogs.sql
```

### Authentication Setup

For LDAP/SSO integration:
```yaml
AUTHENTICATION_TYPE: ldap
LDAP_SERVER: ldap.orange.com
LDAP_BASE_DN: dc=orange,dc=com
LDAP_BIND_DN: cn=sentinel,dc=orange,dc=com
LDAP_BIND_PASSWORD: <secret>
LDAP_USER_FILTER: (uid=%s)
LDAP_GROUP_MAPPING: admin,security,developer
```

### Git Repository Access

Configure SSH key for Git access:
```bash
# Generate SSH key for Sentinel
ssh-keygen -t rsa -b 4096 -f /tmp/sentinel-git-key

# Add public key to GitLab/GitHub
# Store in Kubernetes secret
kubectl create secret generic git-credentials \
  --from-file=id_rsa=/tmp/sentinel-git-key \
  --from-literal=known_hosts="<gitlab-host-keys>" \
  -n sentinel-prod
```

---

## Part 5: Pilot Program

### Pilot Selection Criteria
- **Criticality**: Select medium to high-risk applications
- **Complexity**: Mix of simple and complex projects
- **Stakeholder Engagement**: Teams willing to invest in feedback
- **Timeframe**: Projects in active development or pre-release
- **Diversity**: Different tech stacks and security domains

### Pilot Projects Template
| Project | Owner | Tech Stack | Criticality | Domains | Start Date |
|---|---|---|---|---|---|
| Project A | John Doe | Java/Spring | High | Source, Dependencies | Month 2 Week 1 |
| Project B | Jane Smith | Python/FastAPI | Medium | Source, Secrets | Month 2 Week 1 |
| Project C | Bob Johnson | Node.js | Medium | Dependencies, Config | Month 2 Week 2 |
| Project D | Alice Brown | Go | Low | Source Code | Month 2 Week 3 |
| Project E | Charlie Wilson | Microservices | High | All | Month 2 Week 4 |

### Onboarding Process

**Day 1: Setup**
1. Create project in Sentinel
2. Configure repository connection
3. Set metadata (owner, team, classification)
4. Select security domains

**Day 2-3: Initial Scan**
1. Run initial scan
2. Review findings
3. Validate accuracy with team
4. Assess false positive rate

**Week 1-2: Triage & Assignment**
1. Security team triages findings
2. Assign to developers with context
3. Developers begin remediation
4. Gather team feedback

**Week 2-4: Feedback & Iteration**
1. Document issues and challenges
2. Refine rules based on feedback
3. Re-scan after fixes
4. Measure cycle time

### Feedback Collection

**Pilot Retrospective Form**:
- What worked well?
- What needs improvement?
- Did findings align with expectations?
- Was remediation guidance clear?
- Integration challenges?
- Performance concerns?
- Recommendation for rollout?

---

## Part 6: Rollout & Scaling

### Wave Planning
- **Wave 1 (Month 4)**: 5-10 medium-priority projects
- **Wave 2 (Month 5)**: 10-20 additional projects + CI/CD integration
- **Wave 3 (Month 6)**: Remaining projects, full blocking mode

### Scaling Considerations

#### Database
- Monitor query performance
- Add read replicas if needed
- Optimize indexes for frequent queries
- Monitor transaction log growth
- Regular VACUUM and ANALYZE

#### Backend
- Scale to 3-5 replicas as load increases
- Monitor memory and CPU
- Enable horizontal pod autoscaling
- Consider adding separate worker pods for heavy scanning

#### Storage
- Monitor PVC usage
- Consider tiered storage (hot/cold)
- Implement workspace cleanup policies
- Archive old scans if needed

#### Network
- Monitor bandwidth usage
- Ensure sufficient Git bandwidth
- Consider Git mirror for large repositories
- Implement rate limiting if needed

---

## Part 7: Training & Documentation

### Training Plan

**Security Team (1 day)**
- Platform overview and architecture
- Using the web interface
- Configuring rules and checks
- Triaging and approving findings
- Hands-on demo with pilot project

**Developer Teams (0.5 day per wave)**
- What is Sentinel and why it matters
- Running scans and viewing results
- Understanding findings and remediation guidance
- Integrating with CI/CD workflow
- Hands-on demo with remediation

**Operations Team (0.5 day)**
- Platform deployment and operations
- Monitoring and alerting
- Backup and recovery
- Troubleshooting common issues
- Escalation procedures

**Administrators (1 day)**
- Complete system administration
- User and role management
- Compliance and audit
- Customization and extension
- API and integration

### Documentation

**For Users**:
- Getting Started Guide
- How to Onboard a Project
- Running Your First Scan
- Understanding Your Findings
- Remediation Workflow
- FAQs and Troubleshooting

**For Operators**:
- Deployment Guide
- Operations Runbook
- Monitoring & Alerting Setup
- Backup & Recovery Procedures
- Upgrade Procedures
- Incident Response Guide

**For Developers**:
- API Documentation
- Integration Guide (CI/CD)
- Custom Rule Development
- Extension Points
- Contributing Guide

---

## Part 8: Success Metrics & KPIs

### Security Metrics
- **Vulnerabilities Found**: 100+ findings in pilot phase
- **Critical Issues**: <10 per month in production
- **Time to Remediation**: Target <15 days average
- **False Positive Rate**: <20%
- **Re-scan Pass Rate**: >90%
- **Compliance Score**: Improving trend

### Operational Metrics
- **Platform Availability**: 99% uptime
- **Scan Success Rate**: >95%
- **Average Scan Duration**: <10 minutes
- **Projects Onboarded**: 30 by end of Phase 3, 50+ by end of year
- **Scans per Month**: 50+ in steady state
- **User Adoption**: 80%+ of team aware and using

### Business Metrics
- **Release Cycle Time**: Reduction of 20%+ in security review
- **Time to Market**: Faster releases with confidence
- **Production Incidents**: Reduction in vulnerabilities found post-deployment
- **Team Satisfaction**: Developer and security team feedback scores
- **Cost per Finding**: Efficiency improvement in security assessment
- **ROI**: Break-even within first year

### Dashboard & Reporting

Create executive dashboard showing:
- Scans per week (trend)
- Critical findings (trend)
- Projects onboarded (progress to goal)
- Average remediation time (trend)
- Team satisfaction scores
- Platform health and uptime

Monthly reports for:
- Executive leadership
- Security team
- Development teams
- Operations team

---

## Part 9: Troubleshooting & Support

### Common Issues & Solutions

**Issue: Scans timing out**
- Increase `SENTINEL_SCAN_TIMEOUT` environment variable
- Check Git clone performance
- Review rule complexity
- Consider splitting large repositories

**Issue: High false positive rate**
- Review and refine rules
- Adjust thresholds and patterns
- Add exceptions for known patterns
- Validate against security team expertise

**Issue: Database connection pooling**
- Monitor connection pool size
- Increase if needed via `SENTINEL_DB_POOL_SIZE`
- Review slow queries
- Add database read replicas

**Issue: Authentication failures**
- Verify LDAP/SSO configuration
- Check network connectivity to auth server
- Review user group mappings
- Test with admin account

**Issue: Git access failures**
- Verify SSH keys and permissions
- Check network connectivity to Git server
- Review repository credentials
- Test Git clone manually

### Support Procedure

1. **Tier 1 Support** (User questions, basic troubleshooting)
   - Documented FAQ and troubleshooting guides
   - Slack channel for quick questions
   - Email support queue

2. **Tier 2 Support** (Configuration, integration issues)
   - Platform team escalation
   - Configuration review and adjustment
   - Integration support

3. **Tier 3 Support** (Critical issues, bugs)
   - Development team involvement
   - Potential code changes
   - Hotfixes if critical

### Incident Response

**Severity Levels**:
- **Critical**: Platform down, data loss, security impact
- **High**: Feature not working, significant performance degradation
- **Medium**: Degraded functionality, workaround available
- **Low**: Minor issues, cosmetic, no user impact

**Response Times**:
- Critical: 15 minutes
- High: 1 hour
- Medium: 4 hours
- Low: Next business day

---

## Part 10: Appendix - Technical References

### Repository Structure
```
sentinel-security-validation/
├── sentinel-security-backend/    # FastAPI backend
│   ├── src/
│   │   ├── main.py              # Application entry point
│   │   ├── core/                # Core application logic
│   │   ├── services/            # Business logic services
│   │   ├── api/                 # REST API endpoints
│   │   ├── workers/             # Scanning workers
│   │   ├── models/              # Database models
│   │   └── config.py            # Configuration
│   ├── migrations/              # Database migrations
│   ├── tests/                   # Unit tests
│   ├── Dockerfile
│   └── pyproject.toml
│
├── sentinel-security-validation_Latest/  # React frontend
│   ├── src/
│   │   ├── components/          # React components
│   │   ├── pages/               # Page components
│   │   ├── services/            # API service layer
│   │   ├── hooks/               # Custom React hooks
│   │   └── App.tsx              # Root component
│   ├── public/                  # Static assets
│   ├── Dockerfile
│   └── package.json
│
├── kubernetes/                  # K8s manifests
│   ├── namespace.yaml
│   ├── database.yaml
│   ├── backend.yaml
│   ├── frontend.yaml
│   └── ingress.yaml
│
└── documentation/               # Documentation
    ├── DEPLOYMENT.md
    ├── API.md
    └── OPERATIONS.md
```

### Key Files & Locations
- **Configuration**: `/etc/sentinel/config.yaml`
- **Database**: PostgreSQL at `postgresql.sentinel-prod.svc.cluster.local:5432`
- **Logs**: `kubectl logs deployment/sentinel-backend -n sentinel-prod`
- **Workspace**: `/code/data/workspaces/`
- **API Docs**: `https://api.sentinel.orange.com/docs`

### Important Commands
```bash
# Deployment
kubectl apply -f kubernetes/

# Logs
kubectl logs -f deployment/sentinel-backend -n sentinel-prod
kubectl logs -f deployment/sentinel-frontend -n sentinel-prod

# Database
kubectl exec -it postgresql-0 -n sentinel-prod -- psql -U sentinel

# Scaling
kubectl scale deployment sentinel-backend --replicas=3 -n sentinel-prod

# Restarts
kubectl rollout restart deployment/sentinel-backend -n sentinel-prod

# Backups
kubectl get pvc -n sentinel-prod
```

---

## Next Steps

1. **Gain Approval**: Present this implementation guide to stakeholders
2. **Reserve Resources**: Secure Kubernetes, database, and team capacity
3. **Kick Off Project**: Hold project kickoff meeting
4. **Begin Phase 1**: Start infrastructure and deployment work
5. **Weekly Status**: Report progress to executive sponsor
6. **Pilot Success**: Achieve pilot program success criteria
7. **Full Rollout**: Proceed with gradual rollout
8. **Optimization**: Continuous improvement and optimization

---

**For questions or clarifications on this implementation guide, contact the Sentinel Security Validation team.**
