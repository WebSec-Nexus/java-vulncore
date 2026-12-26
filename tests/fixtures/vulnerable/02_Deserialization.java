package com.example.vulnerable;

import java.io.InputStream;
import java.io.ObjectInputStream;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.alibaba.fastjson.JSON;

public class DeserializationService {
    public Object deserializeRaw(InputStream stream) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(stream);
        return ois.readObject(); // JAVA-SEC-002 Finding
    }

    public ObjectMapper configureMapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping(); // JAVA-SEC-002 Finding
        return mapper;
    }

    public Object parseFastjson(String untrustedPayload) {
        return JSON.parseObject(untrustedPayload); // JAVA-SEC-002 Finding
    }
}
