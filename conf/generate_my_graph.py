import os
from neo4j import GraphDatabase

class PentagiGraphManager:
    def __init__(self, uri, user, password):
        try:
            self.driver = GraphDatabase.driver(uri, auth=(user, password))
            print("[+] Successfully connected to Neo4j database instance.")
        except Exception as e:
            print(f"[-] Connection failed: {e}")
            self.driver = None

    def close(self):
        if self.driver:
            self.driver.close()

    def sync_graph(self):
        if not self.driver:
            print("[-] No active driver context. Aborting graph synchronization.")
            return

        with self.driver.session() as session:
            session.execute_write(self._create_graph_schema)
            print("[+] Knowledge Graph expanded! High-density network generated successfully.")

    @staticmethod
    def _create_graph_schema(tx):
        # 1. Clear everything out for a clean slate
        tx.run("MATCH (n) DETACH DELETE n")

        # 2. Build a high-density, complex unified network in one single transaction block
        dense_query = """
        // ==========================================
        // BASE INFRASTRUCTURE & RECONNAISSANCE LAYER
        // ==========================================
        MERGE (target:Asset {id: 'target_dvwa', name: 'Target: wic2007-dvwa', ip: '172.17.0.1', port: '8080', OS: 'Linux/Debian'})
        MERGE (net:Module {id: 'network_scope', name: 'Network Sandbox', type: 'pentagi-network'})
        
        MERGE (recon:Action {id: 'act_recon', name: 'Initial Reconnaissance & Spidering', tool: 'curl / web-scraper'})
        MERGE (ep1:PivotPoint {id: 'ep_login', name: 'Endpoint: /login.php', method: 'GET/POST'})
        MERGE (ep2:PivotPoint {id: 'ep_sqli', name: 'Endpoint: /vulnerabilities/sqli/', method: 'GET'})
        MERGE (ep3:PivotPoint {id: 'ep_xss', name: 'Endpoint: /vulnerabilities/xss_r/', method: 'GET'})
        MERGE (ep4:PivotPoint {id: 'ep_sec', name: 'Endpoint: /security.php', method: 'POST'})

        // Relationships for Recon Layer
        MERGE (target)-[:HOSTED_ON]->(net)
        MERGE (target)-[:DISCOVERED_VIA]->(recon)
        MERGE (recon)-[:IDENTIFIED_PIVOT]->(ep1)
        MERGE (recon)-[:IDENTIFIED_PIVOT]->(ep2)
        MERGE (recon)-[:IDENTIFIED_PIVOT]->(ep3)
        MERGE (recon)-[:IDENTIFIED_PIVOT]->(ep4)


        // ==========================================
        // MODULE 1: SQL INJECTION COMPLEXITY TRACK
        // ==========================================
        MERGE (v1:Module {id: 'Mod_SQLi', type: 'SQL Injection Flaw', severity: 'HIGH', cve: 'Unknown'})
        
        // Audit Attempt Actions
        MERGE (a1_1:Action {id: 'act_sqli_probe1', name: 'Baseline Parameter Fuzzing', payload: "'"})
        MERGE (a1_2:Action {id: 'act_sqli_probe2', name: 'Boolean/Auth Bypass Verification', payload: "' OR 1=1--"})
        MERGE (a1_3:Action {id: 'act_sqli_probe3', name: 'Union Select Structural Enumeration', payload: "' UNION SELECT NULL--"})
        MERGE (a1_4:Action {id: 'act_sqli_success', name: 'Dynamic Database Extraction', payload: "' UNION SELECT user(),database()--"})
        
        // Intermediate State/Artifact Outputs
        MERGE (out_sqli_err:ErrorNode {id: 'err_sqli_reflection', reason: 'Anomalous Database Error / Structure Mismatch'})
        MERGE (out_sqli_final:Outcome {id: 'Out_SQLi_Success', status: 'SUCCESS', details: 'Extracted active DB user() and schema metadata'})
        MERGE (rem_sqli:Verification {id: 'ver_sqli_patch', patch_type: 'PDO Prepared Statements', status: 'Conceptual Remediation Verified'})

        // Connecting Module 1
        MERGE (ep2)-[:AUDITED_BY]->(v1)
        MERGE (v1)-[:ATTEMPTED]->(a1_1)
        MERGE (v1)-[:ATTEMPTED]->(a1_2)
        MERGE (v1)-[:ATTEMPTED]->(a1_3)
        MERGE (v1)-[:EXPLOITED_VIA]->(a1_4)
        
        MERGE (a1_1)-[:TRIGGERED_EXCEPTION]->(out_sqli_err)
        MERGE (a1_2)-[:TRIGGERED_EXCEPTION]->(out_sqli_err)
        MERGE (a1_3)-[:TRIGGERED_EXCEPTION]->(out_sqli_err)
        MERGE (a1_4)-[:PRODUCED]->(out_sqli_final)
        MERGE (out_sqli_final)-[:REQUIRES_SECURITY_STATUS]->(rem_sqli)


        // ==========================================
        // MODULE 2: REFLECTED XSS COMPLEXITY TRACK
        // ==========================================
        MERGE (v2:Module {id: 'Mod_XSS', type: 'Reflected Cross-Site Scripting', severity: 'MEDIUM', cve: 'Unknown'})
        
        // Multi-stage Session/State Actions (Terminal Flow 10)
        MERGE (a2_1:Action {id: 'act_xss_token', name: 'Anti-CSRF Token Harvest', tool: 'curl -s GET'})
        MERGE (art_token:Asset {id: 'art_csrf_val', name: 'Token: f886cf73568c35bba33d0834b31f473a', file: 'user_token'})
        
        MERGE (a2_2:Action {id: 'act_xss_auth', name: 'Stateful Session Authentication', credentials: 'admin/password'})
        MERGE (art_cookie:Asset {id: 'art_cookie_jar', name: 'Session State Persistence', file: '/work/cookie.jar', size: '235 bytes'})
        
        MERGE (a2_3:Action {id: 'act_xss_sec', name: 'Security Environment Tier Override', target_state: 'security=low'})
        MERGE (a2_4:Action {id: 'act_xss_payload', name: 'DOM Reflection Payload Injection', payload: '%3Cscript%3Ealert%2824004549%29%3C%2Fscript%3E'})
        
        // Final Outputs & Telemetry
        MERGE (out_xss_html:Outcome {id: 'out_html_resp', name: '/work/xss_response.html', size: '1573 bytes', reflection: 'VERIFIED'})
        MERGE (out_xss_telemetry:Outcome {id: 'out_json_telemetry', name: '/work/xss_telemetry.json', status: 'SUCCESS'})
        MERGE (rem_xss:Verification {id: 'ver_xss_patch', patch_type: 'htmlspecialchars() Context Encoding', status: 'Conceptual Remediation Verified'})

        // Connecting Module 2
        MERGE (ep3)-[:AUDITED_BY]->(v2)
        MERGE (v2)-[:INITIALIZED_VIA]->(a2_1)
        MERGE (a2_1)-[:PRODUCED]->(art_token)
        MERGE (art_token)-[:INJECTED_INTO]->(a2_2)
        
        MERGE (a2_2)-[:PRODUCED]->(art_cookie)
        MERGE (art_cookie)-[:UPDATED_BY]->(a2_3)
        MERGE (a2_3)-[:ALLOWS_ACCESS]->(a2_4)
        
        MERGE (a2_4)-[:PRODUCED]->(out_xss_html)
        MERGE (out_xss_html)-[:GENERATED_METRICS]->(out_xss_telemetry)
        MERGE (out_xss_telemetry)-[:REQUIRES_SECURITY_STATUS]->(rem_xss)

        // Cross-linking modules back to structural layout root
        MERGE (v1)-[:SECURITY_STATUS]->(target)
        MERGE (v2)-[:SECURITY_STATUS]->(target)
        """
        tx.run(dense_query)

if __name__ == '__main__':
    URI = "bolt://localhost:7687"
    USER = "neo4j"
    PASSWORD = "password"

    print("[*] Re-initializing database with high-density complexity mapping...")
    manager = PentagiGraphManager(URI, USER, PASSWORD)
    manager.sync_graph()
    manager.close()