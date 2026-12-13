-- Existing rules run continuously. Store the recurring window independently
-- of the absolute expiry used by rule cleanup.
ALTER TABLE custom_rules ADD COLUMN schedule TEXT NOT NULL DEFAULT '';
ALTER TABLE profile_rules ADD COLUMN schedule TEXT NOT NULL DEFAULT '';

-- format remains the matching scope. Only feeds with a different wire syntax
-- need an explicit parser, so old sources and presets keep their behavior.
ALTER TABLE blocklists ADD COLUMN input_format TEXT
    CHECK(input_format IS NULL OR (input_format='hosts' AND format='domains')
          OR (input_format='adblock' AND format='wildcard'));
