package com.example.safe;

import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectInputFilter;
import com.fasterxml.jackson.databind.ObjectMapper;

public class SafeDeserializationService {
    public Object deserializeSafe(InputStream stream) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(stream);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.safe.*;!*"));
        return ois.readObject(); // Safe with filter
    }

    public ObjectMapper configureSafeMapper() {
        ObjectMapper mapper = new ObjectMapper();
        // Safe Jackson without default typing
        return mapper;
    }
}
