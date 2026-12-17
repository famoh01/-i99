# DATABASE_SECURITY_REPORT.md

## Scope

Static inventory of database connection and SQL indicators in selectively extracted source/configuration text. Values of connection strings and credential-like literals are never reported. Database dumps, binary assets, and live servers were not accessed.

- Candidate text files scanned: 299
- Connection/API indicators: 0
- SQL/query indicators: 273
- Stored procedure/function/call indicators: 0
- Auth/account/game-management-adjacent query indicators: 1

## Database connection/API locations

No recognized connection indicator was identified in the scanned file types. This does not establish that the game has no database connections.

## Query and procedure inventory

| Location | Indicator |
|---|---|
| `LastChaos Nina classic/Data/Interface/xml/PremiumChar.xml:51` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBWiki.xml:127` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBWiki.xml:211` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBWiki.xml:237` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBWiki.xml:263` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBWiki.xml:283` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBWiki.xml:419` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBWiki.xml:492` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBWiki.xml:514` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ConsoleUI.xml:38` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/TitleEffect.xml:15` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/DominationSearchLobby.xml:12` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChatblockList.xml:27` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PvPranking_New.xml:20` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Catalog.xml:21` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Catalog.xml:35` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Catalog.xml:85` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Catalog.xml:189` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Catalog.xml:266` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Catalog.xml:285` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Catalog.xml:323` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Catalog.xml:378` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/skill_new.xml:40` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/skill_new.xml:71` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/skill_new.xml:101` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/expeditionGroup.xml:15` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/questAccept.xml:45` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UITrade.xml:9` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UITrade.xml:25` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBInvenEP1Iris.xml:5` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/skinNpc.xml:21` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/portal.xml:35` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/SimplePlayerInfoUI.xml:112` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Talk.xml:21` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Talk.xml:55` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Talk.xml:66` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Mods.xml:26` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/partyInfo_New.xml:4` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PetStash.xml:37` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PetStash.xml:127` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PetStash_buff.xml:45` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PetStash_buff.xml:111` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopNpc.xml:18` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopNpc.xml:43` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopNpc.xml:58` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/WildPetInfo.xml:230` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/WildPetInfo.xml:256` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBPersonalShopSearch.xml:30` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBPersonalShopSearch.xml:62` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PetTraining.xml:25` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PetTraining.xml:48` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PetTraining.xml:71` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingOptionUI.xml:8` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingOptionUI.xml:49` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:443` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:468` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:493` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:518` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:543` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:579` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:601` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:623` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:656` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew_New.xml:678` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChangeColorName.xml:31` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/skinSelectRST.xml:21` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Product_02.xml:52` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NPCScroll.xml:20` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/WareHouseNew.xml:6` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/WareHouseNew.xml:13` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopRST.xml:18` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopRST.xml:43` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopRST.xml:58` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ItemMenuUI.xml:5` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PetItemMix.xml:19` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PetItemMix.xml:40` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBItemRestore.xml:30` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NoticeNew.xml:4` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Teleport.xml:48` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/questBook.xml:51` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBInventory.xml:78` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/SimplePlayerMenuUI.xml:5` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/SimplePlayerMenuUI.xml:16` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity.xml:14` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/InsectCollectBox.xml:18` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingGuild.xml:52` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBPrestige.xml:60` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew.xml:346` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew.xml:371` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew.xml:396` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew.xml:432` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew.xml:454` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew.xml:487` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CharecterInfoNew.xml:509` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/helper.xml:26` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/helper.xml:34` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/helper.xml:63` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/helper.xml:70` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/MerchantRST.xml:39` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/MerchantRST.xml:52` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/MerchantRST.xml:134` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Partyauto_Can invite list.xml:33` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UILoginAllowedTelepor.xml:6` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PromoCode.xml:23` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/GuildBattle.xml:52` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/skinSelect.xml:21` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_info.xml:44` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_info.xml:74` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_info.xml:95` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_info.xml:116` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_info.xml:139` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/MerchantLogRST.xml:5` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/DonationTier.xml:62` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_infoori.xml:44` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_infoori.xml:74` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_infoori.xml:95` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_infoori.xml:116` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/affinity_infoori.xml:139` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingEx - Copy.xml:44` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingEx - Copy.xml:73` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingEx - Copy.xml:150` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingEx - Copy.xml:185` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/server_select.xml:37` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/server_select.xml:56` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UIInvenJewelBagp.xml:16` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBInvenEP1Bag.xml:5` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBMute.xml:47` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingEx.xml:38` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingEx.xml:74` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingEx.xml:153` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingEx.xml:189` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/DivineShopRST.xml:113` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/partyInfo.xml:4` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingExLast.xml:44` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingExLast.xml:73` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingExLast.xml:150` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/RankingExLast.xml:185` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/itemproduct.xml:14` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Process.xml:18` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Process.xml:73` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Character_create.xml:183` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Character_create.xml:210` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Character_create.xml:244` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Character_create.xml:271` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/customTitle.xml:58` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/customTitle.xml:79` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/customTitle.xml:100` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBPromoKeyInput.xml:55` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/BossRespawn.xml:30` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/auction.xml:374` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/auction.xml:391` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/auction.xml:472` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/auction.xml:519` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UIInventoryp.xml:8` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/portal_old.xml:35` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/expedition.xml:27` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/expedition.xml:52` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/expedition.xml:77` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/expedition.xml:102` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PremiumDesign.xml:4` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PremiumDesign.xml:14` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/helper_student.xml:30` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/helper_student.xml:38` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/partyInfo_old.xml:4` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NewsUI.xml:35` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBCostumeShop.xml:122` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBCostumeShop.xml:157` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CubeRank.xml:36` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/CubeRank.xml:72` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/guildstash_02.xml:19` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/guildstash_02.xml:26` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/guildstash_02.xml:39` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopOwnerNpc.xml:45` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopOwnerNpc.xml:54` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/helper_guardian_info.xml:27` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/WareHouse.xml:6` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/WareHouse.xml:13` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/WareHouse.xml:36` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/WareHouse.xml:49` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBNpcShop.xml:12` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBNpcShop.xml:62` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBNpcShop.xml:69` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NickName.xml:14` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Personal shop.xml:28` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Personal shop.xml:53` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Personal shop.xml:86` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Personal shop.xml:93` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/questView.xml:32` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/questRestore.xml:23` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChangeEquipment.xml:30` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChangeEquipment.xml:45` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/MiniInventoryRST.xml:13` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/character_select.xml:24` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/character_select.xml:76` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/character_select.xml:237` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShop.xml:18` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShop.xml:43` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShop.xml:58` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/partyInfo0.xml:4` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Shop.xml:15` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Shop.xml:33` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NoticeInfo.xml:8` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/questComplete.xml:45` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Exchange.xml:18` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Exchange.xml:34` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Exchange.xml:50` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UIInventoryTrash.xml:15` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UIInvenCashBagp.xml:5` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/MailBox.xml:26` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/MailBox.xml:56` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/MailBox.xml:86` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopOwnerNpcRST.xml:45` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/personalShopOwnerNpcRST.xml:54` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/SSkillLearn.xml:20` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/AutoBot.xml:121` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingUI.xml:11` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingUI.xml:73` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingUI.xml:89` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingUI.xml:105` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingUI.xml:121` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingUI.xml:169` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingUI.xml:185` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingUI.xml:201` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChattingUI.xml:217` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/guildmemberlist.xml:4` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Partyauto_partylist.xml:36` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/customTitle_new.xml:53` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/customTitle_new.xml:74` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/customTitle_new.xml:95` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Tatoo.xml:20` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/Tatoo.xml:38` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UIIconSupport.xml:67` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChangeWeapon.xml:24` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ChangeWeapon.xml:39` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/DominationRating.xml:15` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/GuildStashUseRecord.xml:15` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/questDesign.xml:25` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/questDesign.xml:38` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/questDesign.xml:91` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/DominationCreateLobby.xml:15` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/DominationCreateLobby.xml:28` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/calendar.xml:53` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UIItemCollection.xml:188` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/UIItemCollection.xml:241` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/PvPranking.xml:20` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NewChattingUI.xml:162` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NewChattingUI.xml:177` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NewChattingUI.xml:192` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NewChattingUI.xml:207` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NewChattingUI.xml:222` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NewChattingUI.xml:237` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/bingobox.xml:19` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ProcessNPC.xml:15` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ProcessNPC.xml:67` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/guildtaxhistory.xml:14` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/TransferChar.xml:16` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/TransferChar.xml:46` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/NoticeInfo1.xml:8` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/ZBInvenEP1Iris5.xml:5` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/SystemMenu.xml:32` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Interface/xml/SystemMenu.xml:42` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:6` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:16` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:26` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:36` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:46` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:56` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:66` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:76` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:86` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:96` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:106` | SQL statement/query API indicator |
| `LastChaos Nina classic/Data/Etc/Setting.ini:116` | SQL statement/query API indicator |

## Authentication and game operation coverage

Authentication/account, character, inventory/trading, GM/admin and adjacent query locations were flagged for review; contextual presence is not itself a vulnerability.

| Location | Review context |
|---|---|
| `LastChaos Nina classic/Data/Interface/xml/SystemMenu.xml:32` | authentication/account/game-management context; review query semantics |

## Stored procedures

No procedure/function/call indicator was found in scanned text; database-side routines not included in source/config files cannot be assessed.

## Parameterization and testing

This inventory does not prove that a query is parameterized or safe. API-level parameter use requires call-site/data-flow review. Dynamic tests were not run: this workflow performs static analysis only and does not create/connect to a database. No production or third-party server was contacted or modified.
