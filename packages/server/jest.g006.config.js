module.exports = {
    testEnvironment: "node",
    testMatch: ["<rootDir>/test/g006-*.test.js"],
    transform: {
        "^.+\\.[tj]sx?$": [
            "babel-jest",
            {
                babelrc: false,
                presets: [["@babel/preset-env", { targets: { node: "current" } }], "@babel/preset-typescript"]
            }
        ]
    },
    moduleNameMapper: {
        "^@server$": "<rootDir>/test/mocks/server.js",
        "^@server/(.*)$": "<rootDir>/src/server/$1"
    }
};
