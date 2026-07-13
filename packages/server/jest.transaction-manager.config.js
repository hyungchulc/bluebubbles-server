module.exports = {
    testEnvironment: "node",
    testMatch: ["<rootDir>/test/transaction-manager.test.js"],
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
        "^@server/(.*)$": "<rootDir>/src/server/$1"
    }
};
