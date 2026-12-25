const AllocationsDAO = require("../data/allocations-dao").AllocationsDAO;
const {
    environmentalScripts
} = require("../../config/config");

function AllocationsHandler(db) {
    "use strict";

    const allocationsDAO = new AllocationsDAO(db);

    this.displayAllocations = (req, res, next) => {
        // A4 Insecure DOR 修复：从会话取用户 ID，避免直接访问 /allocations/5 读取其他用户数据。
        // NoSQL 注入（threshold 未转义拼入 $where）仍然保留，Flag 只能通过注入返回其他用户记录获得。
        const {
            userId
        } = req.session;
        const {
            threshold
        } = req.query;

        allocationsDAO.getByUserIdAndThreshold(userId, threshold, (err, allocations) => {
            if (err) return next(err);
            return res.render("allocations", {
                userId,
                allocations,
                environmentalScripts
            });
        });
    };
}

module.exports = AllocationsHandler;
