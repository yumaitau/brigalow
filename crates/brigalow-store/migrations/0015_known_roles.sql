-- People who signed in before 0014 have no roles from their groups on record, so they'd look as if
-- they were waiting for access until they next sign in. Their last session says what those were.
UPDATE brigalow.people p SET group_roles = c.roles
FROM (SELECT DISTINCT ON (org_id, principal->>'actor') org_id, principal->>'actor' AS actor,
             ARRAY(SELECT jsonb_array_elements_text(principal->'roles')) AS roles
      FROM brigalow.credentials WHERE kind = 'session'
      ORDER BY org_id, principal->>'actor', expires_at DESC) c
WHERE p.org_id = c.org_id AND p.actor = c.actor AND cardinality(p.group_roles) = 0
  AND NOT EXISTS (SELECT 1 FROM brigalow.access a WHERE a.org_id = p.org_id AND a.actor = p.actor);
