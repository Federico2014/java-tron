package org.tron.core.store;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.tron.core.capsule.BytesCapsule;
import org.tron.core.db.TronStoreWithRevoking;

@Component
public class PqWitnessKeyStore extends TronStoreWithRevoking<BytesCapsule> {
  @Autowired
  protected PqWitnessKeyStore(@Value("pq-witness-keys") String dbName) {
    super(dbName);
  }
}
