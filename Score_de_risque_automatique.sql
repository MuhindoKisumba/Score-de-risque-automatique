/* =====================================================
    SYSTÈME DE SCORE DE RISQUE AUTOMATIQUE
===================================================== */

-------------------------------------------------------
-- 1 Table score de sécurité
-------------------------------------------------------

CREATE TABLE IF NOT EXISTS security_risk_score (
    username TEXT PRIMARY KEY,
    risk_score INTEGER DEFAULT 0,
    last_event TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    client_ip TEXT
);

-------------------------------------------------------
-- 2 Fonction calcul score
-------------------------------------------------------

CREATE OR REPLACE FUNCTION update_risk_score(
    user_name TEXT,
    event_type TEXT,
    ip TEXT
)
RETURNS VOID AS $$
DECLARE
    points INTEGER := 0;
    total_score INTEGER;
BEGIN

    ---------------------------------------------------
    -- Attribution points selon événement
    ---------------------------------------------------

    IF event_type = 'EXTERNAL_IP' THEN
        points := 20;
    ELSIF event_type = 'GEO_BLOCK' THEN
        points := 40;
    ELSIF event_type = 'OUTSIDE_HOURS' THEN
        points := 15;
    ELSIF event_type = 'RAPID_ACTION' THEN
        points := 25;
    END IF;

    ---------------------------------------------------
    -- Mise à jour score
    ---------------------------------------------------

    INSERT INTO security_risk_score(username, risk_score, client_ip)
    VALUES (user_name, points, ip)
    ON CONFLICT (username)
    DO UPDATE SET
        risk_score = security_risk_score.risk_score + points,
        last_event = NOW(),
        client_ip = ip;

    ---------------------------------------------------
    -- Récupérer score total
    ---------------------------------------------------

    SELECT risk_score INTO total_score
    FROM security_risk_score
    WHERE username = user_name;

    ---------------------------------------------------
    -- Actions selon score
    ---------------------------------------------------

    IF total_score >= 100 THEN
        
        -- Blocage firewall
        PERFORM block_ip_iptables(ip);

    ELSIF total_score >= 80 THEN
        
        -- Blocage utilisateur
        EXECUTE format('ALTER ROLE %I NOLOGIN;', user_name);

    ELSIF total_score >= 50 THEN
        
        -- Alerte sécurité
        PERFORM send_security_alert(user_name, total_score, ip);

    END IF;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 3 Fonction trigger sécurité
-------------------------------------------------------

CREATE OR REPLACE FUNCTION security_event_trigger()
RETURNS TRIGGER AS $$
BEGIN

    PERFORM update_risk_score(
        NEW.username,
        NEW.action,
        NEW.client_addr
    );

    RETURN NEW;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 4 Trigger sur audit_log
-------------------------------------------------------

DROP TRIGGER IF EXISTS risk_monitor ON audit_log;

CREATE TRIGGER risk_monitor
AFTER INSERT ON audit_log
FOR EACH ROW
EXECUTE FUNCTION security_event_trigger();

-------------------------------------------------------
-- 5 Vue monitoring sécurité
-------------------------------------------------------

CREATE OR REPLACE VIEW security_dashboard AS
SELECT
    username,
    risk_score,
    client_ip,
    last_event
FROM security_risk_score
ORDER BY risk_score DESC;

-------------------------------------------------------
-- 6 Vérification
-------------------------------------------------------

-- Voir utilisateurs les plus risqués
-- SELECT * FROM security_dashboard;

-- Réinitialiser score
-- UPDATE security_risk_score SET risk_score = 0 WHERE username='admin_ecole';
