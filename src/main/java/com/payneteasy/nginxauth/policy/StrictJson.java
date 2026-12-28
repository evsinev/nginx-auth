package com.payneteasy.nginxauth.policy;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import java.io.IOException;
import java.io.StringReader;

/**
 * {@link JsonParser} keeps the last of two equal keys, so a merge mistake could replace a policy rule with an empty
 * one. Here a repeated key is an error.
 */
final class StrictJson {

    private StrictJson() {
    }

    static JsonElement parse(String aJson) throws IOException {
        try (JsonReader reader = new JsonReader(new StringReader(aJson))) {
            reader.setStrictness(Strictness.STRICT);
            JsonElement element = read(reader);
            if (reader.peek() != JsonToken.END_DOCUMENT) {
                throw new IOException("trailing data");
            }
            return element;
        }
    }

    private static JsonElement read(JsonReader aReader) throws IOException {
        switch (aReader.peek()) {
            case BEGIN_OBJECT -> {
                JsonObject object = new JsonObject();
                aReader.beginObject();
                while (aReader.hasNext()) {
                    String name = aReader.nextName();
                    if (object.has(name)) {
                        throw new IOException("duplicate key '" + name + "' at " + aReader.getPath());
                    }
                    object.add(name, read(aReader));
                }
                aReader.endObject();
                return object;
            }
            case BEGIN_ARRAY -> {
                JsonArray array = new JsonArray();
                aReader.beginArray();
                while (aReader.hasNext()) {
                    array.add(read(aReader));
                }
                aReader.endArray();
                return array;
            }
            default -> {
                return JsonParser.parseReader(aReader);
            }
        }
    }
}
